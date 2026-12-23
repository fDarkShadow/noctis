#!/usr/bin/env python3
"""Wecodex admin login. Modes: vuln_hotel, vuln_restaurant, patched (no delay), slow (every login is slow), other."""
import os
import re
import time
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("WECODEX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def do_GET(self):
        if urlsplit(self.path).path != "/admin/index.php" or MODE == "other":
            self._send(404, "Not found")
            return
        kind = "Restaurant" if "restaurant" in MODE else "Hotel"
        self._send(200, '<title>%s Admin</title><form action="index.php?action=processlogin" method="post">'
                   '<input name="username"><input name="password" type="password"></form>' % kind)

    def do_POST(self):
        user = self._form().get("username", "")
        if self.path != "/admin/index.php?action=processlogin" or MODE == "other":
            self._send(404, "Not found")
            return
        m = re.fullmatch(r'noctis\w+" AND \(SELECT \* FROM \(SELECT\(SLEEP\((\d)\)\)\)x\) AND "a"="a', user)
        if MODE == "slow":
            time.sleep(6)
        elif MODE.startswith("vuln") and m:
            time.sleep(int(m[1]))
        self._send(200, "<p>Invalid login</p>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
