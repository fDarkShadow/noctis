#!/usr/bin/env python3
"""Kalmia documentation behind a viewToken cookie (CVE-2026-129547).

KALMIA_MODE=vuln     : any non-empty viewToken opens /documentation/
KALMIA_MODE=patched  : the token is validated, the redirect stays
KALMIA_MODE=public   : documentation without authentication
KALMIA_MODE=catchall : every path serves an Rspress page, no redirect
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KALMIA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    PAGE = '<html><head><meta name="generator" content="Rspress v1.37.2"><title>Internal</title></head></html>'

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "catchall" or (MODE == "public" and path.startswith("/documentation")):
            self._send(200, self.PAGE)
        elif path.startswith("/documentation"):
            if MODE == "vuln" and "viewToken=" in self.headers.get("Cookie", ""):
                self._send(200, self.PAGE)
            else:
                target = "/admin/login?docAuth=" + base64.b64encode(path.encode()).decode()
                self._send(307, "", headers=[("Location", target)])
        else:
            self._send(200, "<html><head><title>Kalmia</title></head></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
