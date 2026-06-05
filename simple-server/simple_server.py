from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
import ssl
import threading
import time


HTTP_PORT = 9000
HTTPS_PORT = 9443


class QuietHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class H(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        scheme = "HTTPS" if isinstance(self.connection, ssl.SSLSocket) else "HTTP"
        print(f"[{scheme}] {fmt % args}")

    def _safe_send_text(self, body: bytes, code=200):
        try:
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
            print("Response sent successfully.")
        except (BrokenPipeError, ConnectionResetError):
            print("Client connection closed/reset before response could be delivered.")
        except OSError as e:
            print(f"Socket write failed: {e}")

    def _response_body(self, method_name: str) -> bytes:
        if self.path == "/blocked":
            return b"sensitive censored data\n"
        return f"hello from {method_name}\n".encode()

    def do_GET(self):
        scheme = "HTTPS" if isinstance(self.connection, ssl.SSLSocket) else "HTTP"
        print(f"\n--- {scheme} GET received ---")
        print("Path:", self.path)
        print("Host:", self.headers.get("Host"))
        print("User-Agent:", self.headers.get("User-Agent"))
        print("X-Demo-Block:", self.headers.get("X-Demo-Block"))

        time.sleep(1.0)
        self._safe_send_text(self._response_body(f"{scheme} GET"))

    def do_POST(self):
        scheme = "HTTPS" if isinstance(self.connection, ssl.SSLSocket) else "HTTP"
        print(f"\n--- {scheme} POST received ---")
        print("Path:", self.path)
        print("Host:", self.headers.get("Host"))
        print("User-Agent:", self.headers.get("User-Agent"))
        print("X-Demo-Block:", self.headers.get("X-Demo-Block"))

        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        print("Body:", body)

        time.sleep(1.0)
        self._safe_send_text(self._response_body(f"{scheme} POST"))


def build_ssl_context(certfile: str, keyfile: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    return ctx


def serve_http():
    print(f"HTTP server listening on 0.0.0.0:{HTTP_PORT}")
    QuietHTTPServer(("0.0.0.0", HTTP_PORT), H).serve_forever()


def serve_https():
    default_ctx = build_ssl_context("./simple-server/ok.demo.local.crt", "./simple-server/ok.demo.local.key")
    blocked_ctx = build_ssl_context("./simple-server/blocked.demo.local.crt", "./simple-server/blocked.demo.local.key")

    def sni_callback(sock: ssl.SSLSocket, server_name: str, initial_ctx: ssl.SSLContext):
        print("TLS SNI:", server_name)
        if server_name == "blocked.demo.local":
            sock.context = blocked_ctx
        else:
            sock.context = default_ctx

    default_ctx.sni_callback = sni_callback

    server = QuietHTTPServer(("0.0.0.0", HTTPS_PORT), H)
    server.socket = default_ctx.wrap_socket(server.socket, server_side=True)

    print(f"HTTPS server listening on 0.0.0.0:{HTTPS_PORT}")
    server.serve_forever()


if __name__ == "__main__":
    t1 = threading.Thread(target=serve_http, daemon=True)
    t2 = threading.Thread(target=serve_https, daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
