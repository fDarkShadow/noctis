#!/usr/bin/env python3
"""OpenAEV player lessons API (CVE-2026-71854), answers as observed on 2.260619.0 and 2.260622.0."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("OAEV_MODE", "patched") == "vuln"
OTHER = os.environ.get("OAEV_OTHER", "") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if OTHER:
            return self._send(404, {"error": "Not Found"})
        if path == "/api/settings/public":
            return self._send(200, {"platform_theme": "dark", "platform_lang": "auto"})
        if path.startswith("/api/player/lessons/exercise/") and VULN:
            return self._send(404, {"message": "Element not found: User not found"})
        self._send(401, {"status": 401, "error": "Unauthorized"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
