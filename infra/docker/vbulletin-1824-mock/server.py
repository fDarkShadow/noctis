#!/usr/bin/env python3
"""vBulletin memberlist.php what parameter XSS mock (CVE-2004-1824).

VB1824_MODE:
  vuln     what is printed unencoded
  patched  what is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (names vBulletin)
VB1824_DIR: forum dir, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("VB1824_MODE", "patched")
DIR = os.environ.get("VB1824_DIR", "")
FOOT = "<p>Powered by: vBulletin Version 2.2.9</p>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/1.3.33"
    sys_version = ""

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
        # raw request line: http.server does not decode the query
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s%s</body></html>" % (" ".join(params.values()), FOOT))
        elif parts.path == DIR + "/memberlist.php":
            what = params.get("what", "")
            if MODE != "vuln":
                what = html.escape(what)
            self._send(200, "<html><body><h1>Member List</h1><p>Search: %s</p>%s</body></html>"
                       % (what, FOOT))
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
