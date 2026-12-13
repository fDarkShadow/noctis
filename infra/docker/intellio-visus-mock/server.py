#!/usr/bin/env python3
"""Intellio Visus login mock (default account admin / admin).

VISUS_API: get (GET /authorize?user=&password=, default) or post (JSON POST /login; GET /login answers
a BadRequestException, like the builds that use it).
VISUS_MODE
  vuln       admin / admin returns a session (sid in the JSON body plus session and user cookies).
  patched    every login is refused.
  acceptall  a broken service that returns a session for ANY account (the control suppresses it).
  echo       not this bug: every path answers 200 and reflects the request line.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VISUS_MODE", "patched")
API = os.environ.get("VISUS_API", "get")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookies=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _login(self, user, pw):
        if MODE == "acceptall" or (MODE == "vuln" and user == "admin" and pw == "admin"):
            return self._send(200, json.dumps({"sid": "0123456789abcdef"}),
                              ["session=0123456789abcdef; Path=/", "user=%s; Path=/" % user])
        self._send(401, json.dumps({"error": "invalid credentials"}))

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "Visus echo " + self.path)
        if u.path == "/login":
            if API == "post":
                return self._send(400, json.dumps({"BadRequestException": "bad"}).replace('"BadRequestException"', '"BadRequestException"'))
            return self._send(200, "<html>Visus login</html>")
        if u.path == "/authorize" and API == "get":
            q = parse_qs(u.query)
            return self._login(q.get("user", [""])[0], q.get("password", [""])[0])
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if MODE == "echo":
            return self._send(200, "Visus echo " + raw)
        if self.path == "/login" and API == "post":
            try:
                d = json.loads(raw)
            except ValueError:
                return self._send(400, "{}")
            return self._login(d.get("User", ""), d.get("Password", ""))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
