#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve
import json
import struct

# vuln: devtools 3.2.4; patched: 3.3.1 (token error); echo: a WebSocket that echoes; other: no upgrade;
# standalone: vulnerable HMR port that upgrades on "/" instead of the build assets path.
MODE = os.environ.get("NUXT_DEVTOOLS_MODE", "patched")


def frame(text):
    data = text.encode()
    head = bytes([0x81, len(data)]) if len(data) < 126 else bytes([0x81, 126]) + struct.pack(">H", len(data))
    return head + data


def rpc(data):
    return frame(json.dumps({"type": "custom", "event": "nuxt:devtools:rpc", "data": data}, separators=(",", ":")))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args): pass

    def do_GET(self):
        path = "/" if MODE == "standalone" else "/_nuxt/"
        if MODE == "other" or self.path != path or self.headers.get("Sec-WebSocket-Protocol") != "vite-hmr":
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"ok")
            self.close_connection = True
            return
        self.close_connection = True
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Protocol", "vite-hmr")
        self.end_headers()
        self.wfile.write(frame('{"type":"connected"}'))
        self.wfile.flush()
        head = self.rfile.read(2)
        if len(head) < 2:
            return
        size = head[1] & 0x7F
        if size == 126:
            size = struct.unpack(">H", self.rfile.read(2))[0]
        mask = self.rfile.read(4)
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(size)))
        if MODE == "echo":
            self.wfile.write(frame(data.decode("utf-8", "replace")))
        elif b"openInEditor" in data:
            if MODE in ("vuln", "standalone"):
                reply = '[[2,[[1,2],[3,4],[5,6]]],[0,"t"],[0,"s"],[0,"i"],[0,"noctisrpc1"],[0,"r"],[0,false]]'
            else:
                reply = ('[[2,[[1,2],[3,4],[5,6]]],[0,"t"],[0,"s"],[0,"i"],[0,"noctisrpc1"],[0,"e"],'
                         '[7,{"name":"Error","message":"[Nuxt DevTools] Invalid dev auth token."}]]')
            self.wfile.write(rpc(reply))
        self.wfile.flush()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
