#!/usr/bin/env python3
"""Textpattern CMS index.php q-parameter XSS mock (no CVE).

TQX_MODE
  vuln      index.php?q=... reflects q unescaped inside a "Textpattern Warning" block
  patched   q is HTML-escaped
  catchall  every path reflects q unescaped in a page without the Textpattern warning text (the warning check must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TQX_MODE", "patched")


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
        q = parse_qs(u.query).get("q", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html><body>echo: " + q + "</body></html>")
        if u.path == "/index.php":
            shown = q if MODE == "vuln" else html.escape(q)
            return self._send(200, "<html><b>Textpattern Warning</b>: unknown search term " + shown + "</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
