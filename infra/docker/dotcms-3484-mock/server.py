#!/usr/bin/env python3
"""dotCMS forgotPassword email XSS mock (CVE-2013-3484).

DOTCMS3484_MODE:
  vuln     POST <dir>/forgotPassword prints the raw email inside the reply page
  patched  the email is HTML-encoded
  echo     honeypot without the dotCMS marker: every path prints the raw request body
DOTCMS3484_DIR: install folder, default ""; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus

from mocklib import serve

MODE = os.environ.get("DOTCMS3484_MODE", "patched")
DIR = os.environ.get("DOTCMS3484_DIR", "")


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

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode("latin-1") if n else ""

    def do_GET(self):
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote_plus(self._body()))
        elif self.path.split("?")[0] == DIR + "/application/login/login.html":
            self._send(200, '<html><head><link href="/dotCMS/css/login.css"></head><body>Login</body></html>')
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        raw = self._body()
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote_plus(raw))
        elif self.path.split("?")[0] == DIR + "/forgotPassword":
            email = parse_qs(raw, keep_blank_values=True).get("email", [""])[0]
            if MODE != "vuln":
                email = html.escape(email)
            self._send(200, '<html><head><link href="/dotCMS/css/login.css"></head><body>'
                            "<p>No user found for %s</p></body></html>" % email)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
