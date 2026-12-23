#!/usr/bin/env python3
"""Perspective mock: WebSocket expression validation and the static file handler.

vuln: expressions are eval'ed (5.0.0 Polars server) and ../ escapes the asset root;
patched: expressions are refused and paths stay confined;
other: an unrelated traversal-prone server whose WebSocket echoes frames back.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("PERSPECTIVE_MODE", "patched")
TABLE = b"data_source_one"


def field(num, data):
    out = bytes([num << 3 | 2])
    n = len(data)
    while n > 127:
        out += bytes([n & 127 | 128])
        n >>= 7
    return out + bytes([n]) + data


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 20

    def log_message(self, *args):
        pass

    def _frame(self):
        head = self.rfile.read(2)
        if len(head) < 2 or head[0] & 15 == 8:
            return None
        n = head[1] & 127
        if n == 126:
            n = int.from_bytes(self.rfile.read(2), "big")
        mask = self.rfile.read(4) if head[1] & 128 else bytes(4)
        data = self.rfile.read(n)
        return bytes(b ^ mask[i % 4] for i, b in enumerate(data))

    def _reply(self, data):
        n = len(data)
        head = bytes([0x82, n]) if n < 126 else bytes([0x82, 126]) + n.to_bytes(2, "big")
        self.wfile.write(head + data)

    def _websocket(self):
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        self.end_headers()
        self.close_connection = True
        while (msg := self._frame()) is not None:
            if MODE == "other":
                self._reply(msg)
                continue
            msg_id = msg[:2]
            if msg[2:] == b"\x1a\x00":
                self._reply(msg_id + field(3, field(2, b"count")))
                continue
            if msg[2:] == b"\x22\x00":
                self._reply(msg_id + field(4, field(1, field(1, TABLE))))
                continue
            expr = re.search(rb"pl\.col\(\(\)\.__class__\.__name__ \+ '(\w+)'\)", msg)
            if expr is None or field(2, TABLE) not in msg:
                error = b"Unsupported request"
            elif MODE == "vuln":
                error = (b'ColumnNotFoundError: unable to find column "tuple' + expr.group(1)
                         + b'"; valid columns: ["a", "b"]')
            else:
                error = b"Parse Error: unknown token"
            entry = field(1, b"e") + field(2, field(1, error))
            self._reply(msg_id + field(2, TABLE) + field(9, field(2, entry)))

    def do_GET(self):
        if self.path == "/websocket" and self.headers.get("Upgrade") == "websocket":
            return self._websocket()
        if MODE in ("vuln", "other") and self.path.startswith("/../") and self.path.endswith("/etc/passwd"):
            self._send(200, b"root:x:0:0:root:/root:/bin/bash\n", cors=True)
        else:
            self._send(404, b"")

    def _send(self, code, body, cors=False):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if cors:
            self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
