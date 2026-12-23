#!/usr/bin/env python3
"""Kan attachment download: vuln fetches data: URLs, patched rejects them, echo reflects the query."""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("KAN_MODE", "patched")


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
        u = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, self.path)
            return
        if u.path != "/api/download/attatchment":
            self._send(404, "Not found")
            return
        url = parse_qs(u.query).get("url", [""])[0]
        if MODE == "patched":
            self._json(403, {"message": "URL not allowed"})
        elif url.startswith("data:text/plain;base64,"):
            self._send(200, base64.b64decode(url.split(",", 1)[1]))
        else:
            self._json(400, {"message": "url parameter is required"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
