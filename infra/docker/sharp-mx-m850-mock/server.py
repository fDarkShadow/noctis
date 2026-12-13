#!/usr/bin/env python3
"""Sharp MX-M850 web interface default administrator password mock (no CVE).

SHARP_MODE:
  vuln     the password "admin" logs in (new session cookie), other passwords do not
  patched  every login is refused (no authenticated cookie)
  open     honeypot: /security_password.html shows the administrator page to anyone
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SHARP_MODE", "patched")
ADMIN_PAGE = ("<html><body>User Name: Administrator<br>"
              "<a href=\"/logout.html\">Logout(L)</a></body></html>")
LOGIN_PAGE = "<html><body><form method=post>Login</form></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Rapid Logic/1.1"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return "Rapid Logic/1.1"

    def _send(self, code, body, cookie=None):
        body = body.encode()
        self.send_response(code, None)
        self.send_header("Content-Type", "text/html")
        if cookie:
            self.send_header("Set-Cookie", cookie + "; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        cookie = self.headers.get("Cookie", "")
        if path == "/login.html":
            self._send(200, LOGIN_PAGE, "SID=guest")
        elif path == "/security_password.html":
            if MODE == "open" or (MODE == "vuln" and "SID=admin" in cookie):
                self._send(200, ADMIN_PAGE)
            else:
                self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("latin-1")
        if urlsplit(self.path).path == "/login.html":
            m = re.search(r"ggt_textbox%2810006%29=([^&]*)", body)
            pw = unquote(m.group(1)) if m else ""
            if MODE == "vuln" and pw == "admin":
                self._send(200, "<html><body>ok</body></html>", "SID=admin")
                return
            self._send(200, LOGIN_PAGE, "SID=guest")
            return
        self._send(404, "<html><body>Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
