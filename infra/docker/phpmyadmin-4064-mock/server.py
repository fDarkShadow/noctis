#!/usr/bin/env python3
"""phpMyAdmin 3.4.x setup interface server-name XSS mock (CVE-2011-4064).

Env: PMA_MODE  vuln | patched (default patched)
     PMA_BASE  install directory ("" = web root), default /phpmyadmin
Both modes: GET <base>/setup/index.php sets a session cookie and shows a form token.
POST <base>/setup/index.php with that cookie + token prints the submitted server name:
raw in vuln mode, HTML-escaped in patched mode.
"""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

VULN = os.environ.get("PMA_MODE", "patched") == "vuln"
BASE = os.environ.get("PMA_BASE", "/phpmyadmin").rstrip("/")
SID = "0123456789abcdef0123456789abcdef"
TOKEN = "a1b2c3d4e5f60718293a4b5c6d7e8f90"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == BASE + "/setup/index.php":
            self._send(200, "<html><body><h1>phpMyAdmin setup</h1><form method=\"post\">"
                            "<input type=\"hidden\" name=\"token\" value=\"%s\" /></form></body></html>" % TOKEN,
                       [("Set-Cookie", "phpMyAdmin=%s; path=/; HttpOnly" % SID)])
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        ok = ("phpMyAdmin=" + SID) in self.headers.get("Cookie", "") and form.get("token", [""])[0] == TOKEN
        if urlsplit(self.path).path == BASE + "/setup/index.php" and ok:
            name = form.get("Servers-0-verbose", [""])[0]
            shown = name if VULN else escape(name)
            self._send(200, "<html><body><h1>phpMyAdmin setup</h1><table><tr><td>1</td>"
                            "<td>%s</td><td>localhost</td></tr></table></body></html>" % shown)
        else:
            self._send(404, "<html><body>Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
