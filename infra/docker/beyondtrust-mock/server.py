#!/usr/bin/env python3
"""BeyondTrust appliance mock (CVE-2024-12356): /get_rdf BRDF block, /get_mech_list and the /nw WebSocket.

BEYONDTRUST_MODE: vuln (24.3.1), patched (25.1.1) or other (a site answering JSON on /get_rdf, not an appliance).
"""
import os
import re
import struct
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BEYONDTRUST_MODE", "patched")
VERSION = {"vuln": "24.3.1", "patched": "25.1.1"}.get(MODE)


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
            if self.path.startswith("/get_rdf"):
                return self._send(200, '{"version":"24.3.1","status":"Thank you for using BeyondTrust"}')
            return self._send(404, "Not found")
        if self.path.startswith("/get_rdf"):
            return self._send(200, rdf(), "application/octet-stream")
        if self.path == "/get_mech_list?version=3":
            return self._send(200, '{"company":"noctislab","mechanisms":[]}', "application/json")
        if self.path == "/nw" and self.headers.get("X-Ns-Company") == "noctislab":
            return self._websocket()
        self._send(404, "Not found")

    def _read_text(self):
        head = self.rfile.read(2)
        if len(head) < 2 or head[0] != 0x81:
            return None
        size = head[1] & 0x7F
        if size == 126:
            size = struct.unpack(">H", self.rfile.read(2))[0]
        mask = self.rfile.read(4)
        return bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(size))).decode("latin-1")

    def _websocket(self):
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.end_headers()
        self.close_connection = True
        self.connection.settimeout(10)
        messages = [self._read_text() for _ in range(4)]
        if None in messages or messages[0] != "1\n" or messages[2] != "0\n":
            return
        found = re.match(r"-e \\\\xC0'; \\\\! /usr/bin/curl -s (http://\S+) #\n$", messages[3])
        if found and MODE == "vuln":
            try:
                urllib.request.urlopen(found.group(1), timeout=5)
            except Exception:
                pass


if __name__ == "__main__":
    serve(Handler, HTTPServer)
