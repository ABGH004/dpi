package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

var (
	bannedPath       = "/blocked"
	bannedHeaderName = "x-demo-block"
	bannedHeaderVal  = "yes"
	bannedUserAgent  = "badbot"
	bannedBodyWord   = "blocked"
	maxBufferSize    = 8192
)

type flowKey struct {
	srcIP, dstIP     string
	srcPort, dstPort uint16
}

type flowState struct {
	buf     []byte
	blocked bool
}

var (
	mu    sync.Mutex
	flows = map[flowKey]*flowState{}
)

func main() {
	if len(os.Args) < 2 {
		fmt.Printf("Usage: sudo %s <interface>\n", os.Args[0])
		return
	}

	iface := os.Args[1]

	handle, err := pcap.OpenLive(iface, 1600, true, pcap.BlockForever)
	if err != nil {
		log.Fatal(err)
	}
	defer handle.Close()

	if err := handle.SetBPFFilter("tcp and ip and port 9000"); err != nil {
		log.Fatal(err)
	}

	fmt.Println("DPI demo listening on", iface)
	fmt.Println("Link type:", handle.LinkType())
	fmt.Println("Rules:")
	fmt.Println(" - block path containing", bannedPath)
	fmt.Println(" - block header", bannedHeaderName+":", bannedHeaderVal)
	fmt.Println(" - block User-Agent containing", bannedUserAgent)
	fmt.Println(" - block POST body containing", bannedBodyWord)

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	for packet := range packetSource.Packets() {
		handlePacket(handle, packet)
	}
}

func handlePacket(handle *pcap.Handle, packet gopacket.Packet) {
	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if ipLayer == nil || tcpLayer == nil {
		return
	}

	ip := ipLayer.(*layers.IPv4)
	tcp := tcpLayer.(*layers.TCP)

	var eth *layers.Ethernet
	if ethLayer := packet.Layer(layers.LayerTypeEthernet); ethLayer != nil {
		eth = ethLayer.(*layers.Ethernet)
	}

	if len(tcp.Payload) == 0 {
		return
	}

	// Only inspect client -> server requests to port 9000.
	if tcp.DstPort != 9000 {
		return
	}

	key := flowKey{
		srcIP:   ip.SrcIP.String(),
		dstIP:   ip.DstIP.String(),
		srcPort: uint16(tcp.SrcPort),
		dstPort: uint16(tcp.DstPort),
	}

	mu.Lock()
	st, ok := flows[key]
	if !ok {
		st = &flowState{}
		flows[key] = st
	}
	if st.blocked {
		mu.Unlock()
		return
	}

	st.buf = append(st.buf, tcp.Payload...)
	if len(st.buf) > maxBufferSize {
		st.buf = st.buf[len(st.buf)-maxBufferSize:]
	}

	fmt.Printf("Seen %s:%d -> %s:%d payload=%q\n",
		ip.SrcIP, tcp.SrcPort, ip.DstIP, tcp.DstPort, string(tcp.Payload))

	reason := detectHTTPBlock(st.buf)
	if reason != "" {
		st.blocked = true
		mu.Unlock()

		fmt.Println("=== BLOCK RULE MATCHED ===")
		fmt.Printf("%s:%d -> %s:%d\n", ip.SrcIP, tcp.SrcPort, ip.DstIP, tcp.DstPort)
		fmt.Println("Reason:", reason)

		if err := injectRSTPair(handle, eth, ip, tcp); err != nil {
			log.Println("inject error:", err)
		}
		return
	}

	mu.Unlock()
}

func detectHTTPBlock(data []byte) string {
	s := string(data)

	// Need at least one request line ending before we do useful work.
	lineEnd := strings.Index(s, "\r\n")
	if lineEnd == -1 {
		return ""
	}

	requestLine := s[:lineEnd]
	parts := strings.Split(requestLine, " ")
	if len(parts) < 2 {
		return ""
	}

	method := parts[0]
	path := parts[1]

	// Rule 1: URL/path blocking
	if strings.Contains(path, bannedPath) {
		return "blocked URL path: " + path
	}

	// Headers may not be complete yet.
	headersEnd := strings.Index(s, "\r\n\r\n")
	if headersEnd == -1 {
		return ""
	}

	headerPart := s[lineEnd+2 : headersEnd]
	body := s[headersEnd+4:]

	// Rule 2a: custom header
	headers := strings.Split(headerPart, "\r\n")
	for _, h := range headers {
		colon := strings.Index(h, ":")
		if colon == -1 {
			continue
		}

		name := strings.ToLower(strings.TrimSpace(h[:colon]))
		value := strings.ToLower(strings.TrimSpace(h[colon+1:]))

		if name == bannedHeaderName && value == bannedHeaderVal {
			return "blocked header " + bannedHeaderName + ": " + bannedHeaderVal
		}

		if name == "user-agent" && strings.Contains(value, bannedUserAgent) {
			return "blocked User-Agent containing " + bannedUserAgent
		}
	}

	// Rule 3: POST body
	if method == "POST" {
		if strings.Contains(strings.ToLower(body), bannedBodyWord) {
			return "blocked POST body containing " + bannedBodyWord
		}
	}

	return ""
}

func injectRSTPair(handle *pcap.Handle, eth *layers.Ethernet, ip *layers.IPv4, tcp *layers.TCP) error {
	payloadLen := uint32(len(tcp.Payload))
	nextSeq := tcp.Seq + payloadLen

	fmt.Println("Injecting forward RST...")
	if err := injectRST(handle, eth,
		ip.SrcIP, ip.DstIP,
		tcp.SrcPort, tcp.DstPort,
		nextSeq, tcp.Ack,
		false,
	); err != nil {
		return err
	}

	fmt.Println("Injecting reverse RST...")
	if err := injectRST(handle, eth,
		ip.DstIP, ip.SrcIP,
		tcp.DstPort, tcp.SrcPort,
		tcp.Ack, nextSeq,
		true,
	); err != nil {
		return err
	}

	return nil
}

func injectRST(handle *pcap.Handle,
	origEth *layers.Ethernet,
	srcIP, dstIP net.IP,
	srcPort, dstPort layers.TCPPort,
	seq, ack uint32,
	reverse bool,
) error {
	ip := &layers.IPv4{
		SrcIP:    srcIP.To4(),
		DstIP:    dstIP.To4(),
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
	}

	tcp := &layers.TCP{
		SrcPort: srcPort,
		DstPort: dstPort,
		Seq:     seq,
		Ack:     ack,
		RST:     true,
		ACK:     true,
		Window:  0,
	}
	tcp.SetNetworkLayerForChecksum(ip)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}

	linkType := handle.LinkType()

	if linkType == layers.LinkTypeEthernet && origEth != nil {
		eth := &layers.Ethernet{
			EthernetType: layers.EthernetTypeIPv4,
		}

		if !reverse {
			eth.SrcMAC = origEth.SrcMAC
			eth.DstMAC = origEth.DstMAC
		} else {
			eth.SrcMAC = origEth.DstMAC
			eth.DstMAC = origEth.SrcMAC
		}

		if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp); err != nil {
			return err
		}
	} else {
		if err := gopacket.SerializeLayers(buf, opts, ip, tcp); err != nil {
			return err
		}
	}

	fmt.Printf("RST %s:%d -> %s:%d seq=%d ack=%d len=%d\n",
		srcIP, srcPort, dstIP, dstPort, seq, ack, len(buf.Bytes()))

	return handle.WritePacketData(buf.Bytes())
}
