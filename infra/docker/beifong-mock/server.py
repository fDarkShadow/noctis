#!/usr/bin/env python3
"""Beifong stream-audio mock. Modes: vuln (Linux build with {filename:path}),
windows (backslash traversal), echo (audio route answering the request back),
patched."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("BEIFONG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.path.startswith("/stream-audio/"):
            return self._send(404, "Not found")
        name = unquote(self.path[len("/stream-audio/"):])
        if MODE == "vuln" and name.startswith("../") and name.endswith("etc/passwd"):
            return self._send(200, "root:x:0:0:root:/root:/bin/sh\n", "audio/wav")
        if MODE == "windows" and "/" not in name and name.startswith("..\\") \
                and name.lower().endswith("windows\\win.ini"):
            return self._send(200, "; for 16-bit app support\r\n[fonts]\r\n", "audio/wav")
        if MODE == "echo":
            return self._send(404, "Audio file not found: " + self.path + " root:x:0:0: [fonts]")
        return self._send(404, "Audio file not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
