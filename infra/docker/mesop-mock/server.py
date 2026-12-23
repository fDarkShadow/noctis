#!/usr/bin/env python3
"""Mesop mock (CVE-2026-33057). MESOP_MODE: vuln (sandbox server), patched (plain Mesop application: /exec-py is not a
route), other (not Mesop, 500 on every POST), catchall (Mesop page, but every POST fails)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MESOP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        tag = "div" if MODE == "other" else "mesop-app"
        self._send(200, f'<!doctype html><html><body><{tag} ngCspNonce="x"></{tag}></body></html>')

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE in ("other", "catchall") or (MODE == "vuln" and self.path == "/exec-py"):
            return self._send(500, "<!doctype html><title>500 Internal Server Error</title><h1>Internal Server Error</h1>")
        self._send(405, "<h1>Method Not Allowed</h1>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
