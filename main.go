package main

import (
	"encoding/binary"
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
	httpPort         = layers.TCPPort(9000)
	httpsPort        = layers.TCPPort(9443)
	bannedPath       = "/blocked"
	bannedHeaderName = "x-demo-block"
	bannedHeaderVal  = "yes"
	bannedUserAgent  = "badbot"
	bannedBodyWord   = "blocked"
	bannedSNI        = "blocked.demo.local"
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

	if err := handle.SetBPFFilter("tcp and ip and (port 9000 or port 9443)"); err != nil {
		log.Fatal(err)
	}

	fmt.Println("DPI demo listening on", iface)
	fmt.Println("Link type:", handle.LinkType())
	fmt.Println("HTTP rules on port 9000:")
	fmt.Println(" - block path containing", bannedPath)
	fmt.Println(" - block header", bannedHeaderName+":", bannedHeaderVal)
	fmt.Println(" - block User-Agent containing", bannedUserAgent)
	fmt.Println(" - block POST body containing", bannedBodyWord)
	fmt.Println("TLS rule on port 9443:")
	fmt.Println(" - block SNI", bannedSNI)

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

	if tcp.DstPort != httpPort && tcp.DstPort != httpsPort {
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

	fmt.Printf("Seen %s:%d -> %s:%d payload_len=%d\n",
		ip.SrcIP, tcp.SrcPort, ip.DstIP, tcp.DstPort, len(tcp.Payload))

	var reason string
	switch tcp.DstPort {
	case httpPort:
		reason = detectHTTPBlock(st.buf)
	case httpsPort:
		reason = detectTLSBlock(st.buf)
	}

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

	if strings.Contains(path, bannedPath) {
		return "blocked URL path: " + path
	}

	headersEnd := strings.Index(s, "\r\n\r\n")
	if headersEnd == -1 {
		return ""
	}

	headerPart := s[lineEnd+2 : headersEnd]
	body := s[headersEnd+4:]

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

	if method == "POST" && strings.Contains(strings.ToLower(body), bannedBodyWord) {
		return "blocked POST body containing " + bannedBodyWord
	}

	return ""
}

func detectTLSBlock(data []byte) string {
	sni, ok := extractTLSClientHelloSNI(data)
	if !ok {
		return ""
	}
	if strings.EqualFold(sni, bannedSNI) {
		return "blocked TLS SNI: " + sni
	}
	return ""
}

func extractTLSClientHelloSNI(data []byte) (string, bool) {
	if len(data) < 5 {
		return "", false
	}
	if data[0] != 0x16 {
		return "", false
	}

	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	if len(data) < 5+recordLen {
		return "", false
	}

	record := data[5 : 5+recordLen]
	if len(record) < 4 || record[0] != 0x01 {
		return "", false
	}

	helloLen := int(record[1])<<16 | int(record[2])<<8 | int(record[3])
	if len(record) < 4+helloLen {
		return "", false
	}

	hello := record[4 : 4+helloLen]
	if len(hello) < 34 {
		return "", false
	}

	pos := 34

	if len(hello) < pos+1 {
		return "", false
	}
	sessionIDLen := int(hello[pos])
	pos++
	if len(hello) < pos+sessionIDLen {
		return "", false
	}
	pos += sessionIDLen

	if len(hello) < pos+2 {
		return "", false
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	if len(hello) < pos+cipherSuitesLen {
		return "", false
	}
	pos += cipherSuitesLen

	if len(hello) < pos+1 {
		return "", false
	}
	compressionMethodsLen := int(hello[pos])
	pos++
	if len(hello) < pos+compressionMethodsLen {
		return "", false
	}
	pos += compressionMethodsLen

	if len(hello) < pos+2 {
		return "", false
	}
	extensionsLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	if len(hello) < pos+extensionsLen {
		return "", false
	}

	extensionsEnd := pos + extensionsLen
	for pos+4 <= extensionsEnd {
		extType := binary.BigEndian.Uint16(hello[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hello[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extensionsEnd {
			return "", false
		}

		if extType == 0x0000 {
			ext := hello[pos : pos+extLen]
			if len(ext) < 2 {
				return "", false
			}

			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			if len(ext) < 2+listLen {
				return "", false
			}

			p := 2
			for p+3 <= 2+listLen {
				nameType := ext[p]
				nameLen := int(binary.BigEndian.Uint16(ext[p+1 : p+3]))
				p += 3
				if p+nameLen > 2+listLen {
					return "", false
				}
				if nameType == 0x00 {
					return string(ext[p : p+nameLen]), true
				}
				p += nameLen
			}
			return "", false
		}

		pos += extLen
	}

	return "", false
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

	if handle.LinkType() == layers.LinkTypeEthernet && origEth != nil {
		eth := &layers.Ethernet{EthernetType: layers.EthernetTypeIPv4}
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
