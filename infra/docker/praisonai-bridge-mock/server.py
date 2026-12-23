#!/usr/bin/env python3
"""PraisonAI browser bridge mock (CVE-2026-40289): WebSocket handshake on /ws.

BRIDGE_MODE: vuln (no Origin check), patched (403 without a local Origin, like 4.5.140+ for a
remote client), other (a different WebSocket application that accepts anyone).
"""
import base64
import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BRIDGE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _plain(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def do_GET(self):
        key = self.headers.get("Sec-WebSocket-Key")
        if self.path != "/ws" or not key:
            return self._plain(404, "Not Found")
        if MODE == "patched" and not self.headers.get("Origin"):
            return self._plain(403, "")
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        name = "Example Chat Server" if MODE == "other" else "PraisonAI Browser Server"
        msg = json.dumps({"type": "status", "status": "connected", "message": "Connected to " + name, "session_id": ""},
                         separators=(",", ":")).encode()
        head = bytes([0x81, len(msg)]) if len(msg) < 126 else bytes([0x81, 126]) + len(msg).to_bytes(2, "big")
        self.wfile.write(head + msg)
        self.wfile.flush()
        self.close_connection = True


if __name__ == "__main__":
    serve(Handler, HTTPServer)
