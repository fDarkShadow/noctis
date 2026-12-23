#!/usr/bin/env python3
"""Parse Server mock (CVE-2026-30947). PARSE_MODE: vuln (< 8.6.16), patched, open (classes readable), getclosed (only "get" closed on _User) or nolivequery; PARSE_MOUNT (default /parse). Replies copied from parseplatform/parse-server 8.6.15 and 8.6.16."""
import base64
import hashlib
import json
import os
import struct
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("PARSE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.headers.get("Upgrade", "").lower() == "websocket" and MODE != "nolivequery":
            return self._websocket()
        mount = os.environ.get("PARSE_MOUNT", "/parse")
        path = self.path.split("?")[0]
        if path not in (mount + "/classes/_User", mount + "/classes/_Role"):
            return self._send(404, "Not Found")
        if self.headers.get("X-Parse-Application-Id") != "myAppId":
            return self._send(403, '{"error":"unauthorized"}', "application/json")
        where = json.loads(parse_qs(urlsplit(self.path).query).get("where", ["{}"])[0])
        op = "get" if list(where) == ["objectId"] and isinstance(where["objectId"], str) else "find"
        closed = "get" if MODE == "getclosed" else "find"
        if MODE == "open" or path.endswith("_Role") or op != closed:
            return self._send(200, '{"results":[]}', "application/json")
        self._send(400, '{"code":119,"error":"Permission denied"}', "application/json")

    def _push(self, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        head = bytes([0x81, len(data)]) if len(data) < 126 else bytes([0x81, 126]) + struct.pack(">H", len(data))
        self.wfile.write(head + data)
        self.wfile.flush()

    def _frame(self):
        head = self.rfile.read(2)
        if len(head) < 2:
            return None
        n = head[1] & 0x7F
        if n == 126:
            n = struct.unpack(">H", self.rfile.read(2))[0]
        mask = self.rfile.read(4)
        return bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(n)))

    def _websocket(self):
        key = self.headers.get("Sec-WebSocket-Key", "") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
        self.end_headers()
        self.close_connection = True
        self.connection.settimeout(20)
        try:
            while True:
                frame = self._frame()
                if frame is None:
                    return
                msg = json.loads(frame)
                if msg.get("op") == "connect":
                    self._push({"op": "connected", "clientId": "mock"})
                elif msg.get("op") == "subscribe":
                    if MODE == "patched" and msg["query"]["className"] == "_User":
                        self._push({"op": "error", "error": "Permission denied", "code": 119, "reconnect": False, "requestId": 1})
                    else:
                        self._push({"op": "subscribed", "clientId": "mock", "requestId": 1})
        except (OSError, ValueError):
            return


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
