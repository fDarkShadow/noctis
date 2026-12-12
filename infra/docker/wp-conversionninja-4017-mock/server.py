#!/usr/bin/env python3
"""WordPress Conversion Ninja plugin lp/index.php id parameter XSS mock (CVE-2014-4017).

WPCN_MODE:
  vuln     <dir>/wp-content/plugins/conversionninja/lp/index.php prints id raw in the landing page markup
  patched  id is HTML-encoded
  echo     catch-all: every path prints the landing page with id raw
WPCN_DIR: WordPress folder, default "/wordpress"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPCN_MODE", "patched")
DIR = os.environ.get("WPCN_DIR", "/wordpress")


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
        i = parse_qs(parts.query).get("id", [""])[0]
        if MODE == "echo" or parts.path == DIR + "/wp-content/plugins/conversionninja/lp/index.php":
            if MODE == "patched":
                i = html.escape(i)
            self._send(200, '<html><body><form action="index.php"><input type="hidden" name="id" value="%s" /></form></body></html>' % i)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
