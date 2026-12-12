#!/usr/bin/env python3
"""Open Web Analytics login owa_user_id XSS mock (CVE-2014-1456).

OWA1456_MODE:
  vuln        POST <dir>/index.php (owa_action=base.login) prints owa_user_id unencoded in the login form
  vulnfilter  same flaw, but <script> tags are removed from the value first (quote still unescaped)
  patched     owa_user_id is HTML-escaped
  echo        honeypot: every path prints every form/query value unencoded (no OWA title)
OWA1456_DIR: OWA folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OWA1456_MODE", "patched")
DIR = os.environ.get("OWA1456_DIR", "")

FORM = ("<html><head><title>Open Web Analytics</title></head><body><h1>Open Web Analytics</h1>"
        '<form method="post"><input type="text" name="owa_user_id" value="%s"></form>'
        "<p>Powered by <a>Web Analytics</a></p></body></html>")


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

    def _handle(self, params):
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if urlsplit(self.path).path != DIR + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("owa_user_id", "")
        if MODE == "patched":
            value = html.escape(value)
        elif MODE == "vulnfilter":
            value = value.replace("<script>", "").replace("</script>", "")
        self._send(200, FORM % value)

    def do_GET(self):
        self._handle(dict(parse_qsl(urlsplit(self.path).query, keep_blank_values=True)))

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        self._handle(dict(parse_qsl(self.rfile.read(n).decode(), keep_blank_values=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
