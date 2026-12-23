#!/usr/bin/env python3
"""OpenCode Studio API mock. vuln: 2.4.3, patched: 2.4.4, other: unrelated health endpoint."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OPENCODE_STUDIO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/health":
            version = "2.4.4" if MODE == "patched" else "2.4.3"
            self._json(200, {"status": "ok", "version": version})
        elif self.path == "/api/paths" and MODE != "other":
            self._json(200, {"detected": None, "current": None,
                             "candidates": ["/home/u/.config/opencode/opencode.json",
                                            "/home/u/.config/opencode/opencode.jsonc"]})
        else:
            self._json(404, {"error": "Not found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
