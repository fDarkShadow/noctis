#!/usr/bin/env python3
"""ClipBucket signup.php username XSS mock (CVE-2014-4187).

CB4187_MODE:
  vuln     POST <dir>/signup.php prints the username field unescaped, GET shows the empty form
  patched  username is HTML-escaped
  echo     honeypot: every path prints every form/query value unescaped (no ClipBucket text)
CB4187_DIR: ClipBucket folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CB4187_MODE", "patched")
DIR = os.environ.get("CB4187_DIR", "")

FORM = ("<html><head><title>Sign up - ClipBucket</title></head><body>"
        '<form method="post"><input name="username" value="%s"></form>'
        '<div class="msg">%s</div><p>Powered by ClipBucket</p></body></html>')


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
        if urlsplit(self.path).path != DIR + "/signup.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        name = params.get("username", "")
        if name:
            if MODE != "vuln":
                name = html.escape(name)
            self._send(200, FORM % (name, "Username is not valid: " + name))
            return
        self._send(200, FORM % ("", ""))

    def do_GET(self):
        self._handle(dict(parse_qsl(urlsplit(self.path).query, keep_blank_values=True)))

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        self._handle(dict(parse_qsl(self.rfile.read(n).decode(), keep_blank_values=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
