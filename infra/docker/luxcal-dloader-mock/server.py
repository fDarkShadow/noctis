#!/usr/bin/env python3
"""LuxCal dloader.php mock (CVE-2025-25224). LUX_MODE: vuln (5.3.2: serves files without login), patched (5.3.3),
catchall (every dloader.php request returns a PNG attachment), other. LUX_DIR: install directory."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LUX_MODE", "patched")
DIR = os.environ.get("LUX_DIR", "")
PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\x00\x00\x00"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _file(self, name):
        self._send(200, PNG, "application/octet-stream",
                   [("Content-Disposition", 'attachment; filename="%s"' % name)])

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other" or url.path != DIR + "/dloader.php":
            return self._send(404, "Not found")
        name = parse_qs(url.query).get("ftd", [""])[0]
        if MODE == "catchall":
            return self._file("lcal.png")
        if MODE == "patched":
            return self._send(200, "no way!")
        if name == "./lcal.png":
            return self._file("lcal.png")
        self._send(200, "File not present")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
