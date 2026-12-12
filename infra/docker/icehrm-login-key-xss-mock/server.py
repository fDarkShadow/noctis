#!/usr/bin/env python3
"""IceHrm login.php key parameter XSS mock (no CVE).

ICEHRM_MODE:
  vuln     <dir>/app/login.php prints the key value raw inside an inline script
  patched  the key value is HTML-encoded
  echo     catch-all: every path prints the key value raw and carries the product marker
ICEHRM_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ICEHRM_MODE", "patched")
DIR = os.environ.get("ICEHRM_DIR", "").rstrip("/")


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
        if MODE != "echo" and parts.path != DIR + "/app/login.php":
            self._send(404, "<html><body>Not Found</body></html>")
            return
        key = parse_qs(parts.query).get("key", [""])[0]
        if MODE == "patched":
            key = html.escape(key)
        self._send(200, "<html><head><title>IceHRM Login</title></head><body><h1>>IceHRM Login<</h1>"
                        "<script>var key = '%s';</script></body></html>" % key)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
