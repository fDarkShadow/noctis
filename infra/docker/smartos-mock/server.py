#!/usr/bin/env python3
"""SmartOS orangerpcd login over websocket (CVE-2026-132152). The vulnerable
build runs the second login parameter through a shell; the mock does not run a
shell, it only honours the "';sleep N;exit M;#" shape. SMARTOS_MODE=other is
another web server without the websocket."""
import base64
import hashlib
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("SMARTOS_MODE", "patched")


class WebSocketHandler(BaseHTTPRequestHandler):
    """Just enough of RFC 6455 for short text messages."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _plain(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _upgrade(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True

    def _recv(self):
        head = self.rfile.read(2)
        if len(head) < 2 or head[0] & 0x0F != 1:
            return None
        n = head[1] & 0x7F
        if n == 126:
            n = int.from_bytes(self.rfile.read(2), "big")
        mask = self.rfile.read(4) if head[1] & 0x80 else bytes(4)
        data = self.rfile.read(n)
        return bytes(b ^ mask[i % 4] for i, b in enumerate(data)).decode("utf-8", "replace")

    def _send_text(self, text):
        data = text.encode()
        head = bytes([0x81, len(data)]) if len(data) < 126 else b"\x81\x7e" + len(data).to_bytes(2, "big")
        self.wfile.write(head + data)
        self.wfile.flush()


class Handler(WebSocketHandler):
    def do_GET(self):
        if MODE == "other" or self.path != "/websocket/":
            return self._plain(404, b"Not found")
        self._upgrade()
        while True:
            message = self._recv()
            if message is None:
                return
            try:
                request = json.loads(message)
                response = str(request["params"][1])
            except (ValueError, KeyError, IndexError, TypeError):
                return
            injected = re.match(r"';(?:sleep (\d+);)?exit \d+;#$", response)
            if MODE == "vuln" and injected and injected.group(1):
                time.sleep(min(int(injected.group(1)), 10))
            self._send_text(json.dumps(
                {"jsonrpc": "2.0", "id": request.get("id"), "error": {"code": "EACCESS"}},
                separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
