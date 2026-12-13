#!/usr/bin/env python3
"""Adiscon LogAnalyzer index.php filter reflected XSS mock.

LOGANALYZER_XSS_MODE:
  vuln     /loganalyzer/index.php reflects filter unescaped in the page title
  patched  filter is HTML-escaped
  echo     honeypot: any path answers 200 with a LogAnalyzer page and reflects the filter parameter
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOGANALYZER_XSS_MODE", "patched")
PAGE = "/loganalyzer/index.php"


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

    @staticmethod
    def _page(q):
        return "<html><head><title>Adiscon LogAnalyzer %s</title></head><body>Syslog viewer</body></html>" % q

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query).get("filter", [""])[0]
        if MODE == "echo":
            return self._send(200, self._page(q))
        if u.path != PAGE:
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, self._page(q))
        self._send(200, self._page(html.escape(q)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
