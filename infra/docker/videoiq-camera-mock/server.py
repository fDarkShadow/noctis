#!/usr/bin/env python3
"""VideoIQ camera Wicket login mock (default account supervisor / supervisor).

GET / hands out a JSESSIONID. The login POST (path /;JSESSIONID=<id>?wicket:...IFormSubmitListener::)
answers 302 with Set-Cookie JSESSIONID=<same id> on a successful login, 200 with no cookie otherwise.

VIDEOIQ_MODE
  vuln       supervisor / supervisor keeps the session id; any other account does not.
  patched    no login keeps the session id.
  acceptall  every login keeps the session id (the feed's random-account control suppresses it).
  echo       not this bug: every path answers 200 and reflects the request line (including the session id).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("VIDEOIQ_MODE", "patched")
SID = "A1B2C3D4E5F60718293A4B5C6D7E8F90"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, "VideoIQ echo " + self.path, [("Set-Cookie", "JSESSIONID=%s; Path=/" % SID)])
        if self.path == "/":
            return self._send(200, "<html>VideoIQ</html>", [("Set-Cookie", "JSESSIONID=%s; Path=/" % SID)])
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if MODE == "echo":
            return self._send(200, "VideoIQ echo " + self.path)
        if not re.match(r"^/;JSESSIONID=[0-9A-Za-z]+\?wicket:", self.path):
            return self._send(404, "Not found")
        f = parse_qs(raw, keep_blank_values=True)
        ok = MODE == "acceptall" or (MODE == "vuln" and f.get("userName", [""])[0] == "supervisor"
                                     and f.get("password", [""])[0] == "supervisor")
        if ok:
            return self._send(302, "", [("Location", "/home"), ("Set-Cookie", "JSESSIONID=%s; Path=/" % SID)])
        self._send(200, "<html>Login failed</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
