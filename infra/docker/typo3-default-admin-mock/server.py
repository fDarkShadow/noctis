#!/usr/bin/env python3
"""TYPO3 4.x backend login mock (challenge / userident = md5(user:md5(password):challenge)).
T3_MODE: vuln (admin/password logs in), patched (admin has another password), acceptall (every login succeeds).
T3_DIR: install folder, default "" (web root); the login is served at <dir>/typo3/index.php, others 404."""
import hashlib
import os
import random
import string
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("T3_MODE", "patched")
DIR = os.environ.get("T3_DIR", "")
REAL = "password" if MODE == "vuln" else "S3cret-" + "x" * 8
CHALLENGES = {}


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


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

    def _form(self):
        ch = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(32))
        sid = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(26))
        CHALLENGES[ch] = sid
        html = ('<html><body><form action="index.php" method="post"><input type="hidden" name="login_status" value="login">'
                '<input type="hidden" name="challenge" value="%s"><input name="username"><input name="p_field"></form></body></html>' % ch)
        self._send(200, html, [("Set-Cookie", "be_typo_user=%s; path=/" % sid), ("Set-Cookie", "PHPSESSID=%s; path=/" % sid)])

    def do_GET(self):
        if urlsplit(self.path).path == DIR + "/typo3/index.php":
            return self._form()
        self._send(404, "Not found")

    def do_POST(self):
        if urlsplit(self.path).path != DIR + "/typo3/index.php":
            return self._send(404, "Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        ch = (f.get("challenge") or [""])[0]
        ui = (f.get("userident") or [""])[0]
        user = (f.get("username") or [""])[0]
        cookie = self.headers.get("Cookie") or ""
        ok = ch in CHALLENGES and ("be_typo_user=" + CHALLENGES.get(ch, "")) in cookie and (MODE == "acceptall" or (user == "admin" and ui == md5("admin:" + md5(REAL) + ":" + ch)))
        CHALLENGES.pop(ch, None)
        if ok:
            return self._send(302, "", [("Location", "alt_main.php")])
        self._form()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
