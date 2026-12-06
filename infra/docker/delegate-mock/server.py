#!/usr/bin/env python3
"""DeleGate multi-protocol proxy mock — CVE-2005-0861.

HTTP:80 + HTTPS:443 answer every request with a DeleGate "Server:" header, and a
raw POP3 proxy on TCP/110 sends the DeleGate Proxy-POP greeting (form from
nmap-service-probes), then answers QUIT and refuses everything else. Nothing
here crashes: the feed only reads the Server header / the greeting.

DELEGATE_MODE
  vuln     DeleGate 8.11.0 (last vulnerable release, NVD range).
  patched  DeleGate 8.11.1 (fixed release).
DELEGATE_VERSION   overrides the version announced in both protocols.
DELEGATE_SERVER    replaces the whole Server header value (e.g. another server).
DELEGATE_GREETING  replaces the whole POP3 greeting line (without CRLF).

Every page body carries a decoy "DeleGate/7.0.0" string so a test proves the
feed only reads the Server header, never the body.
"""
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DELEGATE_MODE", "patched")
VERSION = os.environ.get("DELEGATE_VERSION") or ("8.11.0" if MODE == "vuln" else "8.11.1")
SERVER = os.environ.get("DELEGATE_SERVER") or f"DeleGate/{VERSION}"
GREETING = os.environ.get("DELEGATE_GREETING") or (
    f"+OK Proxy-POP server (DeleGate/{VERSION} by ysato AT delegate DOT org) "
    "at proxy.example.local starting."
)
POP3_PORT = int(os.environ.get("POP3_PORT", "110"))

BODY = (
    "<html><head><title>DeleGate</title></head><body>"
    "<p>This proxy page mentions DeleGate/7.0.0 in its body only.</p>"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, BODY)

    def do_HEAD(self):
        self._send(200, b"")

    def do_POST(self):
        self.do_GET()


def pop3_client(conn):
    f = conn.makefile("rb")
    try:
        conn.sendall(f"{GREETING}\r\n".encode())
        while True:
            line = f.readline(4096)
            if not line:
                break
            cmd = line.decode("latin-1").strip().split(" ")[0].upper()
            if cmd == "QUIT":
                conn.sendall(b"+OK bye\r\n")
                break
            if cmd:
                conn.sendall(b"-ERR unknown command\r\n")
    except OSError:
        pass
    finally:
        conn.close()


def pop3_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", POP3_PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=pop3_client, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    threading.Thread(target=pop3_server, daemon=True).start()
    serve(Handler, HTTPServer)
