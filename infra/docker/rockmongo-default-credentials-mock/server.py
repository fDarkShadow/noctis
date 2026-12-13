#!/usr/bin/env python3
"""RockMongo default credentials mock.

ROCKMONGO_DC_MODE:
  vuln       admin / admin logs in; the admin page needs the logged-in session
  patched    admin / admin is refused (the password was changed)
  echo       every login is accepted: the random-credentials control suppresses the finding
"""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ROCKMONGO_DC_MODE", "patched")
SESSIONS = set()
LOGIN = "<html><head><title>RockMongo</title></head><body>Login <form></form></body></html>"
ADMIN = "<html><body>Processlist ... Master/Slave ...</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookie=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if cookie:
            self.send_header("Set-Cookie", "PHPSESSID=%s; path=/" % cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if u.path not in ("/index.php", "/rockmongo/index.php") or parse_qs(u.query).get("action", [""])[0] != "login.index":
            return self._send(404, "Not found")
        sid = secrets.token_hex(13)
        user = form.get("username", [""])[0]
        pw = form.get("password", [""])[0]
        if MODE == "echo" or (MODE == "vuln" and user == "admin" and pw == "admin"):
            SESSIONS.add(sid)
        self._send(200, LOGIN, sid)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path not in ("/index.php", "/rockmongo/index.php"):
            return self._send(404, "Not found")
        cookie = self.headers.get("Cookie", "")
        sid = cookie.split("PHPSESSID=")[1].split(";")[0] if "PHPSESSID=" in cookie else ""
        if parse_qs(u.query).get("action", [""])[0] == "admin.index" and sid in SESSIONS:
            return self._send(200, ADMIN)
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
