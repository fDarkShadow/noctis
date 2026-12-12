#!/usr/bin/env python3
"""ATutor login.php path info XSS mock (CVE-2012-6528).

ATUTOR_MODE:
  vuln     <dir>/login.php[/extra] prints the decoded request path in the form action raw (PHP_SELF)
  patched  the path is HTML-encoded
  echo     catch-all: every path prints the decoded request path raw
ATUTOR_DIR: install folder, default "/ATutor"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ATUTOR_MODE", "patched")
DIR = os.environ.get("ATUTOR_DIR", "/ATutor")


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
        path = unquote(urlsplit(self.path).path)
        login = DIR + "/login.php"
        if MODE != "echo" and not (path == login or path.startswith(login + "/")):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "patched":
            path = html.escape(path)
        self._send(200, '<html><head><title>ATutor Login</title></head><body><form action="%s" method="post">'
                   '<input name="form_login" /></form><p>Powered by ATutor</p></body></html>' % path)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
