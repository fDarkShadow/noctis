#!/usr/bin/env python3
"""Glances -w: vuln 4.5.1, legacy 3.4, patched 4.5.2 (still open), auth (401), other."""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("GLANCES_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("utf-8", "replace")).items()}

    def do_GET(self):
        proc = [{"pid": 1, "name": "init", "cmdline": ["/sbin/init"], "memory_percent": 0.1}]
        path = urlsplit(self.path).path
        if MODE == "auth":
            self._json(401, {"detail": "Not authenticated"})
        elif MODE == "other":
            self._send(200, "<html><body>cmdline memory_percent</body></html>", "text/html")
        elif MODE == "legacy" and path == "/api/3/processlist":
            self._json(200, proc)
        elif MODE in ("vuln", "patched") and path == "/api/4/version":
            self._json(200, "4.5.1" if MODE == "vuln" else "4.5.2")
        elif MODE in ("vuln", "patched") and path == "/api/4/processlist/top/1":
            self._json(200, proc)
        else:
            self._json(404, {"detail": "Not Found"})

    def do_POST(self):
        self._send(405, "Method not allowed")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
