#!/usr/bin/env python3
"""Astro site mock: MOCK_MODE=vuln publishes the server sourcemaps, patched does not. LOT_VARIANT=catchall|other."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")
MAP = json.dumps({"version": 3, "file": "index.astro.mjs", "sources": ["../../src/pages/index.astro"],
                  "sourcesContent": ["---\n---\n<h1>mock</h1>\n"], "names": [], "mappings": ""}, separators=(",", ":"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if VARIANT == "catchall":
            return self._send(200, MAP, "application/json")
        if VARIANT != "other" and VULN and path == "/pages/index.astro.mjs.map":
            return self._send(200, MAP, "application/json")
        if path == "/":
            return self._send(200, "<html><body>Site</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
