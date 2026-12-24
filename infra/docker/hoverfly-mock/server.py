#!/usr/bin/env python3
"""Hoverfly admin API mock (CVE-2025-54376): dashboard, protected REST API and the log WebSocket.

HOVERFLY_MODE: vuln (WebSocket open while the REST API asks for credentials), patched (WebSocket
refused too), noauth (nothing protected: everything answers 200) or other (not Hoverfly).
"""
import base64
import hashlib
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("HOVERFLY_MODE", "patched")
LOGS = b'{"logs":[{"level":"info","msg":"serving proxy","time":"2025-01-01T00:00:00Z"}]}'


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            title = "Other Dashboard" if MODE == "other" else "Hoverfly Dashboard"
            self._send(200, f"<html><head><title>{title}</title></head></html>".encode(), "text/html")
        elif self.path == "/api/v2/hoverfly":
            self._send(200 if MODE == "noauth" else 401, b"{}" if MODE == "noauth" else b"")
        elif self.path == "/api/v2/ws/logs" and self.headers.get("Upgrade", "").lower() == "websocket":
            if MODE == "patched":
                self._send(401)
                return
            key = self.headers.get("Sec-WebSocket-Key", "") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
            self.end_headers()
            self.close_connection = True
            self.connection.settimeout(10)
            try:
                if self.rfile.read1(1024):
                    self.wfile.write(b"\x81" + bytes([len(LOGS)]) + LOGS)
                    self.wfile.flush()
                    self.rfile.read1(1024)
            except OSError:
                pass
        else:
            self._send(404)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
