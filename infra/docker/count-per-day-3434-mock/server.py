#!/usr/bin/env python3
"""Count per Day userperspan.php page parameter XSS mock (CVE-2012-3434).

CPD3434_MODE:
  vuln     <dir>/wp-content/plugins/count-per-day/userperspan.php prints the page parameter unencoded
  patched  page is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no Count per Day title)
CPD3434_DIR: WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CPD3434_MODE", "patched")
DIR = os.environ.get("CPD3434_DIR", "")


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
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/wp-content/plugins/count-per-day/userperspan.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        search = params.get("page", "")
        if MODE != "vuln":
            search = html.escape(search)
        self._send(200, "<html><head><title>Count per Day - User per span</title></head>"
                        '<body><form><input name="page" value="%s"></form></body></html>' % search)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
