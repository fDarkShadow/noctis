#!/usr/bin/env python3
"""Mock of the WolfStack cluster secret check (CVE-2026-73519).

WOLFSTACK_MODE: vuln (built-in secret accepted), patched (25.9.2: only recorded peers),
open (answers 200 to any secret), other (another product)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WOLFSTACK_MODE", "patched")

BUILTIN = "wsk_a7f3b9e2c1d4f6a8b0e3d5c7f9a1b3d5e7f9a1c3b5d7e9f0a2b4c6d8e0f1a3"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE != "other" and path == "/api/cluster/secret-status":
            secret = self.headers.get("X-WolfStack-Secret")
            if MODE == "open" or (MODE == "vuln" and secret == BUILTIN):
                return self._json(200, {"has_custom_secret": False})
            if secret is None:
                return self._json(401, {"error": "Not authenticated"})
            return self._json(403, {"error": "Invalid cluster secret"})
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
