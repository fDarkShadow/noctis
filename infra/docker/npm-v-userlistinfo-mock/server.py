#!/usr/bin/env python3
"""NPM-V web interface mock (unauthenticated /userinfo and /userlistinfo, version <= 2.4.1).

NPMV_MODE: vuln (user list and records served without login) | patched (login redirect on both) |
blanket (honeypot: the user page is served, every other request answers with a record that has a password field)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("NPMV_MODE", "patched")
PAGE = "<html><script>function loaddata(){} function loadlist(){} function deleteuser(){} function userchange(){}</script></html>"
USERS = {"admin": "NOCTISsecret1"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/user/user.html":
            self._send(200, PAGE)
        elif MODE == "blanket":
            self._send(200, "admin?NOCTISsecret1?1?")
        elif parts.path in ("/userinfo", "/userlistinfo") and MODE == "vuln":
            if parts.path == "/userinfo":
                self._send(200, "?".join(USERS) + "?")
            else:
                name = (parse_qs(parts.query).get("id1") or [""])[0]
                if name in USERS:
                    self._send(200, f"{name}?{USERS[name]}?1?")
                else:
                    self._send(200, "")
        elif parts.path in ("/userinfo", "/userlistinfo"):
            self._send(302, "", [("Location", "/login.html")])
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
