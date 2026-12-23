#!/usr/bin/env python3
"""DeepSeek Harness web mock (CVE-2026-82533).

DSH_MODE: vuln (0.1.1: /api admits a loopback Host header), patched (0.1.2: token required),
other (a different product that answers 426 to every /api request).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DSH_MODE", "patched")
PAGE = '<!doctype html>\n<html lang="en"><head><title>DeepSeek Harness</title></head><body></body></html>'
# Exact Host without a port: a scanner that does not override the header is refused, even on localhost.
LOOPBACK = ("127.0.0.1", "localhost", "[::1]")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain;charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        host = self.headers.get("Host", "")
        if MODE == "other":
            if path.startswith("/api/"):
                self._send(426, "upgrade required")
            else:
                self._send(200, "<html><head><title>Realtime Hub</title></head></html>", "text/html")
        elif path.startswith("/api/") and host not in LOOPBACK:
            self._send(403, "forbidden")
        elif MODE != "vuln":
            if path.startswith("/api/"):
                self._send(401, "unauthorized")
            else:
                self._send(401, "dsh web authentication required; reopen the URL printed by dsh web.")
        elif path == "/api/events.mux":
            self._send(426, "upgrade required", headers=[("Upgrade", "websocket")])
        elif path == "/":
            self._send(200, PAGE, "text/html; charset=utf-8")
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
