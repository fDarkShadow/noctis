#!/usr/bin/env python3
"""Automad mock (CVE-2026-45332). AUTOMAD_MODE: vuln (<= beta.27), patched (beta.28), setup (not installed yet)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AUTOMAD_MODE", "patched")
COOKIE = "Automad-0123456789abcdef=fedcba9876543210"
TOKEN = "ab" * 32
PAGE = ('<!DOCTYPE html><html><head>\n\t<meta name="csrf" content="%s">\n\t<title>Automad</title></head>'
        '<body><am-root base-url="" base-index=""></am-root></body></html>') % TOKEN


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/dashboard/login" and MODE != "setup":
            self._send(200, PAGE, "text/html; charset=UTF-8", [("Set-Cookie", COOKIE + "; path=/; HttpOnly")])
        elif self.path == "/dashboard/login":
            self._send(301, "", "text/html", [("Location", "/dashboard/setup")])
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if self.path != "/_api/user-collection/create-first-user":
            self._send(404, "Not found", "text/plain")
        elif COOKIE not in self.headers.get("Cookie", "") or "__csrf__=" + TOKEN not in body:
            self._send(403, '{"code":403,"error":"CSRF token mismatch"}')
        elif MODE == "vuln":
            self._send(200, '{"code":200,"error":"A username must start and end with a letter or number."}')
        else:
            self._send(403, '{"code":403,"error":"Another user has been created already"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
