#!/usr/bin/env python3
"""VMware NSX Manager login mock. NSX_MODE: vuln (admin/default gives JSESSIONID + XSRF-TOKEN and /index.html shows the
settings menu), norotate (same, but the login authenticates the login-page JSESSIONID and sets only XSRF-TOKEN),
patched (refused, a fresh unauthenticated JSESSIONID is handed out), acceptall (every login authenticates ->
random-password control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("NSX_MODE", "patched")
SESS = "ABCDEF0123456789"
AUTH = set()


def jsid(cookie):
    for part in (cookie or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == "JSESSIONID":
            return v
    return ""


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
            if jsid(self.headers.get("Cookie")) in AUTH:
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
        if MODE == "acceptall" or (MODE in ("vuln", "norotate") and user == "admin" and pw == "default"):
            if MODE == "norotate":
                sid = jsid(self.headers.get("Cookie"))
                AUTH.add(sid)
                return self._send(302, b"", [("Location", "/index.html"), ("Set-Cookie", "XSRF-TOKEN=0a1b2c3d; Path=/")])
            AUTH.add(SESS)
            return self._send(302, b"", [("Location", "/index.html"),
                                         ("Set-Cookie", "JSESSIONID=" + SESS + "; Path=/; HttpOnly"),
                                         ("Set-Cookie", "XSRF-TOKEN=0a1b2c3d; Path=/")])
        self._send(302, b"", [("Location", "/login.jsp?error=1"), ("Set-Cookie", "JSESSIONID=FAILED1111; Path=/; HttpOnly")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
