#!/usr/bin/env python3
"""Joomla! com_joomnik (Joomnik Gallery) album parameter SQL injection mock.

JOOMNIK_MODE:
  vuln         a single quote in "album" breaks the query and MySQL prints its syntax error
  patched      album is cast, the album page is always shown
  alwayserror   page that prints the same MySQL error on every request (control must reject it)
JOOMNIK_DIR  Joomla folder, default "" (web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("JOOMNIK_MODE", "patched")
DIR = os.environ.get("JOOMNIK_DIR", "")
WARN = "<p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '\'SQLi' at line 1</p>"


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
        if parts.path not in (DIR + "/index.php", DIR + "/"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        page = "<html><body>%s<ul class=\"album\"><li>Home</li></ul></body></html>"
        if params.get("option") != "com_joomnik":
            self._send(200, "<html><body>Welcome</body></html>")
        elif MODE == "alwayserror":
            self._send(200, page % WARN)
        elif MODE == "vuln" and "'" in params.get("album", ""):
            self._send(200, page % WARN)
        else:
            self._send(200, page % "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
