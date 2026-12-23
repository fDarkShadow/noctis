#!/usr/bin/env python3
"""Nango runner tRPC server. Modes: vuln, patched (auth required), other."""
import base64
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NANGO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}

    def _error(self, code, name, message):
        self._send(code, json.dumps({"error": {"json": {"message": message, "data": {"code": name}}}}, separators=(",", ":")))

    def do_GET(self):
        if self.path == "/health":
            self._send(200, '{"result":{"data":{"json":{"status":"ok"}}}}')
        elif MODE == "other":
            self._send(200, "<html></html>", "text/html")
        else:
            self._error(404, "NOT_FOUND", 'No "query"-procedure on path "%s"' % self.path.lstrip("/"))

    def do_POST(self):
        self._json()
        if self.path == "/abort" and MODE == "patched":
            self._error(401, "UNAUTHORIZED", "Unauthorized")
        elif self.path == "/abort":
            self._send(200, '{"result":{"data":{"json":false}}}')
        else:
            self._error(404, "NOT_FOUND", "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
