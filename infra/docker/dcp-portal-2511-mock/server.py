#!/usr/bin/env python3
"""DCP-Portal calendar.php month XSS mock (CVE-2004-2511).

DCP_MODE:
  vuln     <dir>/calendar.php prints the month value raw
  patched  the month value is HTML-encoded
  echo     catch-all: every path prints the month value raw and carries the product marker
DCP_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DCP_MODE", "patched")
DIR = os.environ.get("DCP_DIR", "").rstrip("/")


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
        parts = urlsplit(self.path)
        if MODE != "echo" and parts.path != DIR + "/calendar.php":
            self._send(404, "<html><body>Not Found</body></html>")
            return
        month = parse_qs(parts.query).get("month", ["1"])[0]
        if MODE == "patched":
            month = html.escape(month)
        self._send(200, '<html><body><a href="http://www.dcp-portal.com">DCP-Portal</a><h2>Calendar 2004 / %s</h2></body></html>' % month)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
