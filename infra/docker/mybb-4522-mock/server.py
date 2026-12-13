#!/usr/bin/env python3
"""MyBB member.php login url parameter XSS mock (CVE-2010-4522).

MYBB_MODE:
  vuln     <dir>/member.php?action=login copies url into the hidden redirect field unchanged
  patched  a javascript: url is replaced by the default redirect
  echo     catch-all: every path renders the login form with the url parameter in the hidden field
MYBB_DIR: install folder, default "/mybb"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MYBB_MODE", "patched")
DIR = os.environ.get("MYBB_DIR", "/mybb")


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
        q = parse_qs(parts.query)
        if MODE == "echo":
            url = unquote(q.get("url", [""])[0])
            self._send(200, '<input type="hidden" name="url" value="%s" />' % html.escape(url))
            return
        if parts.path != DIR + "/member.php" or q.get("action", [""])[0] != "login":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        url = q.get("url", [""])[0]
        if MODE != "vuln" and url.lower().startswith("javascript:"):
            url = "index.php"
        self._send(200, '<html><body><form action="member.php" method="post">'
                   '<input type="hidden" name="url" value="%s" /></form></body></html>' % html.escape(url))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
