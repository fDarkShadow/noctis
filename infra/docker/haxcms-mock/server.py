#!/usr/bin/env python3
"""HAX CMS NodeJS mock (CVE-2025-54137). MOCK_MODE: vuln (default account kept), patched (account changed),
accepts_all (returns a token for any password), other (not HAX CMS, returns a token on the same path)."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
SETTINGS = ('window.appSettings ={"login":"/system/api/login","saveOutlinePath":"/system/api/saveOutline",'
            '"getSitesList":"/system/api/listSites"};')
TOKEN = '"eyJhbGciOiJIUzI1NiJ9.eyJpZCI6Im5vY3RpcyJ9.c2lnbmF0dXJl"'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "other" and self.path == "/system/api/connectionSettings":
            return self._send(200, SETTINGS, "application/javascript")
        self._send(404, "Not Found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/system/api/login":
            return self._send(404, "Not Found")
        try:
            data = json.loads(raw)
        except ValueError:
            data = {}
        default = data == {"username": "admin", "password": "admin"}
        if MODE in ("accepts_all", "other") or (MODE == "vuln" and default):
            return self._send(200, TOKEN, "text/html")
        self._send(403, "Forbidden")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
