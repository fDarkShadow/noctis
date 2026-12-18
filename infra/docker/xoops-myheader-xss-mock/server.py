#!/usr/bin/env python3
"""XOOPS mylinks myheader url XSS mock (no CVE).

XMH_MODE
  vuln      /modules/mylinks/myheader.php (also under /xoops and /xoops2) puts url into a link href unfiltered; other pages do not
  patched   a javascript: value is dropped
  catchall  every request reflects the url value unescaped (the absent-page control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XMH_MODE", "patched")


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
        u = urlsplit(self.path)
        name = parse_qs(u.query).get("url", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html><a href=\"" + name + "\">link</a></html>")
        if u.path in ("/modules/mylinks/myheader.php", "/xoops/modules/mylinks/myheader.php", "/xoops2/modules/mylinks/myheader.php"):
            shown = name if MODE == "vuln" else ("" if name.lower().startswith("javascript:") else name)
            return self._send(200, "<html><a href=\"" + shown + "\">link</a></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
