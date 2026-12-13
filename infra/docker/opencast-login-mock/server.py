#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

INDEX = ('<html><body><span translate="LOGOUT"><!-- Logout--></span>'
         '<div ng-show="services.error">{{ services.numErr }}</div></body></html>')
LOGIN = '<html><body><form action="/j_spring_security_check">login</form></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, cookies=(), loc=None):
        body = body.encode()
        self.send_response(code)
        for c in cookies:
            self.send_header("Set-Cookie", c)
        if loc:
            self.send_header("Location", loc)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        mode = os.environ.get("OPENCAST_MODE", "patched")
        if self.path == "/login.html":
            self._send(200, LOGIN, ["JSESSIONID=ANON123; Path=/; HttpOnly"])
        elif self.path == "/index.html":
            ck = self.headers.get("Cookie", "")
            if "SPRING_SECURITY_REMEMBER_ME_COOKIE=" in ck or mode == "always":
                self._send(200, INDEX)
            else:
                self._send(302, "", loc="/login.html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        mode = os.environ.get("OPENCAST_MODE", "patched")
        if self.path != "/j_spring_security_check":
            self._send(404, "Not found")
            return
        n = int(self.headers.get("Content-Length", "0"))
        q = parse_qs(self.rfile.read(n).decode(), keep_blank_values=True)
        ok = mode == "always" or (mode == "vuln" and q.get("j_username") == ["admin"] and q.get("j_password") == ["opencast"])
        if ok:
            self._send(302, "", ["JSESSIONID=AUTH456; Path=/; HttpOnly",
                                 "SPRING_SECURITY_REMEMBER_ME_COOKIE=abc123; Path=/"], loc="/index.html")
        else:
            self._send(302, "", ["JSESSIONID=ANON124; Path=/"], loc="/login.html?error")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
