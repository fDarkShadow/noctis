#!/usr/bin/env python3
"""BeyondTrust appliance mock (CVE-2026-1731): /get_rdf BRDF block, /get_mech_list and the /nw WebSocket.

BT_MODE: vuln (PRA 24.3.4), rs (Remote Support 25.3.1), pra-fixed (PRA 25.1.1), patched (RS 25.3.2),
hotfix (24.3.4 with BT26-02: version unchanged, no execution) or other (another product).
"""
import os
import re
import struct
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BT_MODE", "patched")
VERSION = {"vuln": "24.3.4", "hotfix": "24.3.4", "rs": "25.3.1", "pra-fixed": "25.1.1", "patched": "25.3.2"}.get(MODE)
PRODUCT = "Remote Support" if MODE in ("rs", "patched") else "Privileged Remote Access"


def rdf():
    version = VERSION.encode() + b"\0"
    text = b"0 Successful\nsdcust\n1\n"
    brdf = b"BRDF\x01\x00\x00" + struct.pack("BBB", 0x91, len(version), 0x81) + version
    return text + brdf + b"\x82Thank you for using BeyondTrust\0"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def do_GET(self):
        if VERSION is None:
            return self._send(404, "Not found")
        if self.path.startswith("/get_rdf"):
            return self._send(200, rdf(), "application/octet-stream")
        if self.path == "/login":
            return self._send(200, f"<html><title>BeyondTrust {PRODUCT} Login</title></html>")
        # rs stands for an older appliance that only knows version=2.
        if self.path == "/get_mech_list?version=3" and MODE != "rs":
            return self._send(200, '{"company":"noctislab","mechanisms":[]}', "application/json")
        if self.path == "/get_mech_list?version=2":
            return self._send(200, "company=noctislab;product=ingredi", "text/plain")
        if self.path == "/nw" and self.headers.get("X-Ns-Company") == "noctislab":
            return self._websocket()
        self._send(404, "Not found")

    def _websocket(self):
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.end_headers()
        self.close_connection = True
        self.connection.settimeout(10)
        head = self.rfile.read(2)
        if len(head) < 2:
            return
        size = head[1] & 0x7F
        if size == 126:
            size = struct.unpack(">H", self.rfile.read(2))[0]
        mask = self.rfile.read(4)
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(size))).decode("latin-1")
        found = re.match(r"hax\[\$\(/usr/bin/curl -s (http://[^)\s]+)\)\]\n[0-9a-f-]{30,}\n0\n[^\n]*\n$", payload)
        if found and MODE in ("vuln", "rs"):
            try:
                urllib.request.urlopen(found.group(1), timeout=5)
            except Exception:
                pass


if __name__ == "__main__":
    serve(Handler, HTTPServer)
