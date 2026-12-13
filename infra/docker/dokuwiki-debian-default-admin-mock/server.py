#!/usr/bin/env python3
"""DokuWiki login mock (Debian package default admin). DW_MODE: vuln (admin/fix-your-debconf-settings logs in),
patched (another password), acceptall (every login succeeds). DW_DIR: install folder, default "" (web root)."""
import hashlib
import os
import random
import string
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("DW_MODE", "patched")
DIR = os.environ.get("DW_DIR", "")
REAL = "fix-your-debconf-settings" if MODE == "vuln" else "Another-Secret-1"
AUTH = set()


def rnd(n):
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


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

    def _sid(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "DokuWiki":
                return v
        return ""

    def _dwcookie(self):
        return "DW" + hashlib.md5(self._sid().encode()).hexdigest()[:8] in (self.headers.get("Cookie") or "")

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/doku.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        if q.get("do", [""])[0] == "login":
            sid = rnd(26)
            tok = hashlib.md5(sid.encode()).hexdigest()
            return self._send(200, '<html><body><form><input type="hidden" name="sectok" value="%s"></form></body></html>' % tok,
                              [("Set-Cookie", "DokuWiki=%s; path=/" % sid), ("Set-Cookie", "DWlang=en; path=/")])
        if self._sid() in AUTH and self._dwcookie():
            return self._send(200, '<html><body>Logged in as admin <a href="?do=logout&amp;sectok=x">Log Out</a></body></html>')
        self._send(200, "<html><body>Welcome to the wiki <a href=\"?do=login\">Log In</a></body></html>")

    def do_POST(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/doku.php":
            return self._send(404, "Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        sid = self._sid()
        ok = (f.get("sectok") or [""])[0] == hashlib.md5(sid.encode()).hexdigest() and (
            MODE == "acceptall" or ((f.get("u") or [""])[0] == "admin" and (f.get("p") or [""])[0] == REAL))
        if ok:
            AUTH.add(sid)
            return self._send(302, "", [("Location", "doku.php?id=start"),
                                        ("Set-Cookie", "DW%s=%s; path=/" % (hashlib.md5(sid.encode()).hexdigest()[:8], rnd(20)))])
        self._send(200, "<html><body>Wrong password <a href=\"?do=login\">Log In</a></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
