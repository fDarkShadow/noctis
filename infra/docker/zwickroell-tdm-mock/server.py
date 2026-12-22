#!/usr/bin/env python3
"""ZwickRoell Test Data Management mock (CVE-2026-29522).

TDM_MODE: vuln (firmware as query), vuln_post (form field), vuln_linux, patched (path refused),
honeypot (win.ini and passwd for every request).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("TDM_MODE", "patched")
WIN = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
NIX = "root:x:0:0:root:/root:/bin/bash\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, params):
        if urlsplit(self.path).path != "/server/node_upgrade_srv.js":
            return self._send(404, "Not found")
        if MODE == "honeypot":
            return self._send(200, WIN + NIX)
        f = params.get("firmware", [""])[0]
        if f.endswith("windows/win.ini") and MODE in ("vuln", "vuln_post"):
            return self._send(200, WIN)
        if f.endswith("etc/passwd") and MODE == "vuln_linux":
            return self._send(200, NIX)
        self._send(404, "Firmware not found")

    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query) if MODE != "vuln_post" else {}
        self._handle(q)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._handle(parse_qs(body.decode("latin-1")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
