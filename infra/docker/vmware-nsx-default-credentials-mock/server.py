#!/usr/bin/env python3
"""VMware NSX Manager login mock. NSX_MODE: vuln (admin/default gives JSESSIONID + XSRF-TOKEN and /index.html shows the
settings menu), patched (refused), acceptall (every login authenticates -> random-password control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("NSX_MODE", "patched")
SESS = "JSESSIONID=ABCDEF0123456789"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if p == "/login.jsp":
            return self._send(200, b"<html>NSX login</html>", [("Set-Cookie", "JSESSIONID=PRELOGIN0000; Path=/; HttpOnly")])
        if p == "/index.html":
            if SESS in (self.headers.get("Cookie") or ""):
                return self._send(200, b'<html><a href="#/manage/settings/general">Settings</a></html>')
            return self._send(302, b"", [("Location", "/login.jsp")])
        self._send(404, b"Not found")

    def do_POST(self):
        if urlsplit(self.path).path != "/j_spring_security_check":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        user = (f.get("j_username") or [""])[0]
        pw = (f.get("j_password") or [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and user == "admin" and pw == "default"):
            return self._send(302, b"", [("Location", "/index.html"),
                                         ("Set-Cookie", SESS + "; Path=/; HttpOnly"),
                                         ("Set-Cookie", "XSRF-TOKEN=0a1b2c3d; Path=/")])
        self._send(302, b"", [("Location", "/login.jsp?error=1")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
