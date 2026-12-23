#!/usr/bin/env python3
"""LazyOwn C2 (CVE-2026-68502): /listener and a websocket-only Socket.IO endpoint with the input event.

The patched mode requires a login for the input event, so an anonymous client gets no output."""
import base64
import hashlib
import os
import struct
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("LAZYOWN_MODE", "patched")
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _frame(self, text):
        data = text.encode()
        head = b"\x81" + (bytes([len(data)]) if len(data) < 126 else b"\x7e" + struct.pack(">H", len(data)))
        self.wfile.write(head + data)
        self.wfile.flush()

    def _read(self):
        head = self.rfile.read(2)
        if len(head) < 2 or head[0] & 0x0F != 1:
            return None
        size = head[1] & 0x7F
        if size == 126:
            size = struct.unpack(">H", self.rfile.read(2))[0]
        mask = self.rfile.read(4)
        data = self.rfile.read(size)
        return bytes(b ^ mask[i % 4] for i, b in enumerate(data)).decode("utf-8", "replace")

    def do_GET(self):
        if MODE == "other":
            self._send(200, "<html>It works</html>")
        elif self.path == "/listener":
            self._send(200, "WebSocket listener is running on port 6666.")
        elif self.path.startswith("/socket.io/") and self.headers.get("Upgrade", "").lower() == "websocket":
            self._socketio()
        else:
            self._send(401, "Invalid credentials. Please provide valid username and password.")

    def _socketio(self):
        key = self.headers.get("Sec-WebSocket-Key", "") + GUID
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
        self.end_headers()
        self.close_connection = True
        self._frame('0{"sid":"mockmockmock","upgrades":[],"pingTimeout":20000,"pingInterval":25000}')
        while True:
            msg = self._read()
            if msg is None:
                return
            if msg == "40":
                self._frame('40{"sid":"mocksocket"}')
            elif msg.startswith('42["input"') and MODE == "vuln":
                self._frame('42["output","Documented commands (use help <topic>):\\n$ "]')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
