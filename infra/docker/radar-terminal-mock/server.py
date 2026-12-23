#!/usr/bin/env python3
"""Radar /api/capabilities and /api/local-terminal WebSocket, CVE-2026-82026.

RADAR_MODE: vuln (1.12.1), patched (1.12.2: 403, as for any shared listener), other (an echoing
WebSocket that is not a shell). The vuln mode runs no command: it only evaluates the
`echo NOCTIS$((a*b))` of the probe.
"""
import base64
import hashlib
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("RADAR_MODE", "patched")
CAPS = ('{"exec":false,"localTerminal":false,"logs":false,"portForward":false,'
        '"mcpEnabled":true,"deployment":{"mode":"local"}}')


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _frame(self, message):
        data = json.dumps(message).encode()
        head = bytes([0x81, len(data)]) if len(data) < 126 else bytes([0x81, 126]) + len(data).to_bytes(2, "big")
        self.wfile.write(head + data)
        self.wfile.flush()

    def _read_frame(self):
        head = self.rfile.read(2)
        if len(head) < 2:
            return None
        length = head[1] & 0x7F
        if length == 126:
            length = int.from_bytes(self.rfile.read(2), "big")
        mask = self.rfile.read(4)
        return bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(length)))

    def do_GET(self):
        if self.path == "/api/capabilities":
            return self._send(200, CAPS)
        if self.path != "/api/local-terminal":
            return self._send(404, "{}")
        if MODE == "patched":
            return self._send(403, '{"error":"local terminal is only available over a loopback address"}')
        accept = base64.b64encode(hashlib.sha1(
            (self.headers.get("Sec-WebSocket-Key", "") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept.decode())
        self.end_headers()
        self._frame({"type": "output", "data": "root@radar:~# "})
        while True:
            data = self._read_frame()
            if data is None:
                break
            message = json.loads(data)
            if message.get("type") != "input":
                continue
            self._frame({"type": "output", "data": message["data"]})
            found = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)\n", message["data"])
            if found and MODE == "vuln":
                self._frame({"type": "output", "data": "NOCTIS%d\r\n" % (int(found[1]) * int(found[2]))})
        self.close_connection = True


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
