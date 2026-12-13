#!/usr/bin/env python3
"""Orange Livebox default-credentials mock.

LIVEBOX_DEF_MODE:
  vuln     admin / admin gets the aDuPtHh_OSPPH1 session cookie
  patched  every login is refused (no cookie)
  echo     honeypot: every login gets the cookie (the random-credential control must discard it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("LIVEBOX_DEF_MODE", "patched")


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
        if self.path == "/cgi-bin/logout.exe":
            return self._send(200, "bye")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if self.path != "/cgi-bin/login.exe":
            return self._send(404, "Not found")
        ok = (form.get("user", [""])[0], form.get("pws", [""])[0]) in (("admin", "admin"), ("kpn", "kpn-adsl"))
        if MODE == "echo" or (MODE == "vuln" and ok):
            return self._send(200, "<html>welcome</html>", {"Set-Cookie": "aDuPtHh_OSPPH1=abc123_x#9; path=/"})
        self._send(200, "<html>login failed</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
