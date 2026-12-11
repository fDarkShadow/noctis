#!/usr/bin/env python3
# Mock for CVE-2010-4402 — WordPress Register Plus 3.5.1 registration form:
# wp-login.php?action=register re-prints pass1/pass2 into value="" unencoded.
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("REGPLUS_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self, p1="", p2=""):
        if not VULN_MODE:
            p1, p2 = escape(p1), escape(p2)
        return ('<html><body><form name="registerform" id="registerform" method="post">'
                '<input type="text" name="user_login" id="user_login" value="">'
                '<input type="text" name="user_email" id="user_email" value="">'
                '<input type="text" name="firstname" id="firstname" value="">'
                '<input type="password" name="pass1" id="pass1" value="%s">'
                '<input type="password" name="pass2" id="pass2" value="%s">'
                '</form></body></html>' % (p1, p2))

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/wp-login.php" and "action=register" in u.query:
            self._send(200, self._form())
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        data = parse_qs(self.rfile.read(n).decode(errors="replace"), keep_blank_values=True)
        if u.path == "/wp-login.php" and "action=register" in u.query:
            self._send(200, self._form(data.get("pass1", [""])[0], data.get("pass2", [""])[0]))
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
