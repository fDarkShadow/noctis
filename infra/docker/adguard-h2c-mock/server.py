#!/usr/bin/env python3
"""AdGuard Home mock (CVE-2026-32136). ADGUARD_MODE: vuln (h2c streams are not authenticated) / patched (401 on
the upgraded stream) / noauth (no user configured: status is public) / other (another server answering 401 that
also upgrades to h2c and returns its own page)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

from mocklib import serve

MODE = os.environ.get("ADGUARD_MODE", "patched")
STATUS = json.dumps({"version": "v0.107.72", "language": "", "dns_addresses": ["127.0.0.1"], "dns_port": 53,
                     "http_port": 3000, "protection_enabled": True, "running": True}, separators=(",", ":"))


def frame(kind, flags, stream, payload):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if (self.headers.get("Upgrade") or "").lower() == "h2c":
            self.h2c()
        elif self.path == "/control/status":
            if MODE == "noauth":
                self.send(200, STATUS, "application/json")
            else:
                self.send(401, "")
        else:
            self.send(404, "404 page not found\n")

    def h2c(self):
        self.close_connection = True
        self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n")
        self.wfile.write(frame(4, 0, 0, b""))
        self.wfile.flush()
        preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        if self.rfile.read(len(preface)) != preface:
            return
        while True:
            head = self.rfile.read(9)
            if len(head) < 9:
                return
            payload = self.rfile.read(int.from_bytes(head[:3], "big"))
            if head[3] != 1 or b"/control/status" not in payload:
                continue
            stream = int.from_bytes(head[5:9], "big")
            if MODE == "patched":
                # HPACK: ":status 401" (static name 8, literal value)
                self.wfile.write(frame(1, 5, stream, b"\x08\x03401"))
            else:
                body = STATUS if MODE in ("vuln", "noauth") else "<html>welcome</html>"
                self.wfile.write(frame(1, 4, stream, b"\x88") + frame(0, 1, stream, body.encode()))
            self.wfile.flush()
            return


if __name__ == "__main__":
    serve(Handler, Server)
