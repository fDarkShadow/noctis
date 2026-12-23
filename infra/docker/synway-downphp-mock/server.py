#!/usr/bin/env python3
"""Synway SMG login page and down.php. Modes (SYNWAY_MODE): vuln, patched (login required), echo
(every name returns passwd), other (not a Synway gateway)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
from mocklib import serve

MODE = os.environ.get("SYNWAY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        body = body.encode()
        self.send_response(code)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/":
            return self._send(404, "Not found")
        if MODE == "other":
            return self._send(200, "<html><head><title>Portal</title></head></html>")
        self._send(200, '<html><head><title>网关管理软件</title></head><body><span class="text ml10 mr20">SMG</span></body></html>')

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/down.php":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(302, "", headers={"Location": "/"})
        if MODE in ("echo", "other") or b'name="downfile"\r\n\r\n/etc/passwd\r\n' in data:
            return self._send(200, "root:x:0:0:root:/root:/bin/bash\n", "application/octet-stream",
                              {"Content-Disposition": "attachment; filename=passwd"})
        self._send(200, "file not found", "text/plain")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
