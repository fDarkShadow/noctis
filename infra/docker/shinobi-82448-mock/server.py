#!/usr/bin/env python3
"""Shinobi child node WebSocket. Modes: vuln (shipped key accepted), patched, other (no WebSocket)."""
import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

KEY = "3123asdasdf1dtj1hjk23sdfaasd12asdasddfdbtnkkfgvesra3asdsd3123afdsfqw345"
MODE = os.environ.get("SHINOBI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other" or self.path != "/childNode" or self.headers.get("Upgrade", "").lower() != "websocket":
            self._send(404, "Not found")
            return
        self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        self.wfile.flush()
        self.close_connection = True
        head = self.rfile.read(2)
        if len(head) != 2 or head[0] != 0x81:
            return
        size = head[1] & 0x7F
        if size == 126:
            size = int.from_bytes(self.rfile.read(2), "big")
        mask = self.rfile.read(4)
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(size)))
        try:
            msg = json.loads(data)
        except ValueError:
            return
        if MODE == "vuln" and msg.get("f") == "init" and msg.get("socketKey") == KEY:
            reply = json.dumps({"f": "init_success", "childNodes": {}}, separators=(",", ":")).encode()
            self.wfile.write(bytes([0x81, len(reply)]) + reply)
            self.wfile.flush()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
