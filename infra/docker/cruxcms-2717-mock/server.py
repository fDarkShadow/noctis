#!/usr/bin/env python3
"""CruxCMS 3.0 mock — login.php txtusername reflected XSS (CVE-2010-2717).

CRUX2717_MODE: vuln (txtusername printed raw) | patched (HTML-encoded).
CRUX2717_DIR: install folder (default /cruxcms, "" = web root).
"""
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CRUX2717_MODE", "patched") == "vuln"
DIR = os.environ.get("CRUX2717_DIR", "/cruxcms").rstrip("/")

FORM = ('<html><body><h1>CruxCMS</h1>%s<form method="post" action="login.php">'
        '<input type="text" name="txtusername" /><input type="password" name="txtpassword" />'
        '<input type="submit" name="cmdSubmit" value="Submit" /></form></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == DIR + "/login.php":
            self._send(200, FORM % "")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        if urlsplit(self.path).path == DIR + "/login.php":
            n = int(self.headers.get("Content-Length", 0))
            v = parse_qs(self.rfile.read(n).decode(errors="replace")).get("txtusername", [""])[0]
            shown = v if VULN_MODE else escape(v)
            self._send(200, FORM % ("<p>Login failed for \"%s\"</p>" % shown))
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
