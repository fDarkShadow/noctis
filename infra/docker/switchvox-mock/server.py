#!/usr/bin/env python3
"""Switchvox /pa mock: vuln (sleeps on pg_sleep), patched, slow (every /pa answer late),
degrading (late after the first /pa request), other."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    posts = 0

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><title>PBX</title></html>")
        self._send(200, "<html><head><title>Switchvox</title></head><body>Switchvox SMB</body></html>")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if self.path != "/pa":
            return self._send(404, "Not Found")
        Handler.posts += 1
        if MODE == "slow" or (MODE == "degrading" and Handler.posts > 1):
            time.sleep(7)
        m = re.search(r"<PhoneIP>192\.0\.2\.1'\|\|\(SELECT CASE WHEN pg_sleep\((\d+)\) IS NULL", body)
        if MODE == "vuln" and m and body.startswith("<PolycomIPPhone>"):
            time.sleep(min(int(m.group(1)), 10))
        self._send(200, "<html><body></body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
