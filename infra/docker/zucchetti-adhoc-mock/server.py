#!/usr/bin/env python3
"""Zucchetti Ad Hoc mock (CVE-2025-52179, CVE-2025-52180, CVE-2025-61431).

The advisory publishes no response sample: the page shape here is assumed. ZUCCHETTI_MODE:
  vuln     gsfr_feditorHTML.jsp writes pHtmlSource as is
  patched  the value is HTML-encoded
  echoall  every path echoes the value (not the flaw this test looks for)
ZUCCHETTI_CTX: web context of the Infinity editor page for CVE-2025-61431 ("" or "/infinity").
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ZUCCHETTI_MODE", "patched")
CTX = os.environ.get("ZUCCHETTI_CTX", "")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        value = parse_qs(url.query).get("pHtmlSource", [""])[0]
        editor = url.path in ("/ahrw/jsp/gsfr_feditorHTML.jsp", "/ahi/jsp/gsfr_feditorHTML.jsp",
                              CTX + "/jsp/gsfr_feditorHTML.jsp")
        if MODE == "echoall" or (editor and MODE == "vuln"):
            return self._send(200, "<html><body><div id=\'editor\'>%s</div></body></html>" % value)
        if editor:
            return self._send(200, "<html><body><div id=\'editor\'>%s</div></body></html>" % html.escape(value))
        self._send(404, "<html><body>Not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
