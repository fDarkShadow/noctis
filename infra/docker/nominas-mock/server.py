#!/usr/bin/env python3
"""Nominas login. Modes: vuln, patched (escaped username), broken_db (always the database error), other."""
import os
import re
import time
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("NOMINAS_MODE", "patched")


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
        if MODE != "other" and urlsplit(self.path).path == "/login/login.php":
            self._send(200, '<title> Acceso al Sistema </title><form method="post" action="checklogin.php">')
        else:
            self._send(404, "Not found")

    def do_POST(self):
        user = self._form().get("username", "")
        if MODE == "other" or urlsplit(self.path).path != "/login/checklogin.php":
            self._send(404, "Not found")
            return
        m = re.fullmatch(r"noctis\w+' UNION ALL SELECT ([\d,]+) FROM \(SELECT 1 AS n UNION ALL SELECT 2\) t-- -", user)
        if MODE == "broken_db" or (MODE == "vuln" and m and len(m[1].split(",")) != 4):
            self._send(200, "Fallo de Conexi\u00f3n a la BD")
        else:
            self._send(302, "", headers=[("Location", "login.php")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
