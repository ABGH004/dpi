from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
import time

class QuietHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True

class H(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Optional: quieter default logging
        print("[HTTP]", format % args)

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

    def do_GET(self):
        print("\n--- GET received ---")
        print("Path:", self.path)
        print("User-Agent:", self.headers.get("User-Agent"))
        print("X-Demo-Block:", self.headers.get("X-Demo-Block"))

        time.sleep(1.0)

        if self.path == "/blocked":
            body = b"sensitive censored data\n"
        else:
            body = b"hello from GET\n"

        self._safe_send_text(body)

    def do_POST(self):
        print("\n--- POST received ---")
        print("Path:", self.path)
        print("User-Agent:", self.headers.get("User-Agent"))
        print("X-Demo-Block:", self.headers.get("X-Demo-Block"))

        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        print("Body:", body)

        time.sleep(1.0)

        if self.path == "/blocked":
            resp = b"sensitive censored data\n"
        else:
            resp = b"hello from POST\n"

        self._safe_send_text(resp)

if __name__ == "__main__":
    print("Server listening on 0.0.0.0:9000")
    QuietHTTPServer(("0.0.0.0", 9000), H).serve_forever()
