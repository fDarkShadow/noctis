#!/usr/bin/env python3
"""iBall Baton 150M default-credentials login mock.

IBALL_DEF_MODE:
  vuln     admin / admin (base64) gets the advance.asp redirect + ecos_pw cookie
  patched  every login is sent back to login.asp
  echo     honeypot: every login gets the advance.asp redirect (the random-credential control discards it)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("IBALL_DEF_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/login.asp":
            return self._send(200, "<html><head><title>LOGIN</title></head><body>Login</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if self.path != "/LoginCheck":
            return self._send(404, "Not found")
        try:
            user = base64.b64decode(form.get("Username", [""])[0]).decode()
            pw = base64.b64decode(form.get("Password", [""])[0]).decode()
        except Exception:
            user = pw = ""
        if MODE == "echo" or (MODE == "vuln" and user == "admin" and pw == "admin"):
            return self._send(302, "<html>302 Redirect</html>", {"Location": "http://127.0.0.1/advance.asp", "Set-Cookie": "ecos_pw=YWRtaW4=:language=en; path=/"})
        self._send(302, "<html>302 Redirect</html>", {"Location": "http://127.0.0.1/login.asp"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
