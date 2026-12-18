#!/usr/bin/env python3
"""Open-Xchange App Suite web client detection mock (no CVE).

OXAS_MODE
  vuln     /appsuite/signin carries window.ox + io-ox-copyright (+ v=7.10.6-123 script), style.less served
  patched  404 everywhere
  echo     every path returns the sign-in page (control must suppress it)
  partial  signin page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("OXAS_MODE", "patched")
PAGE = ('<html><head><script src="v=7.10.6-123/boot.js"></script><script>window.ox = {};</script></head>'
        '<body><div class="io-ox-copyright">Open-Xchange</div></body></html>')
LESS = "/* Open-Xchange Inc., 2016 */ .io-ox-help { color: #333; }"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln":
            if path == "/appsuite/signin":
                return self._send(200, PAGE)
            if path == "/appsuite/apps/io.ox/help/style.less":
                return self._send(200, LESS)
        if MODE == "partial":
            if path == "/appsuite/signin":
                return self._send(200, "<html><body>Sign in</body></html>")
            if path == "/appsuite/apps/io.ox/help/style.less":
                return self._send(200, LESS)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
