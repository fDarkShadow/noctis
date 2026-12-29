#!/usr/bin/env python3
"""GoDoxy WebUI mock (CVE-2026-160570): the web manifest and the public version endpoint.

MOCK_MODE: vuln (v0.36.0), patched (v0.36.1), oldest (v0.30.1), before (v0.30.0, older than the flaw),
other (another product that answers the same version string).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
VERSIONS = {"vuln": "v0.36.0", "patched": "v0.36.1", "oldest": "v0.30.1", "before": "v0.30.0", "other": "v0.36.0"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/manifest.json":
            name = "Another App" if MODE == "other" else "GoDoxy"
            about = "A different dashboard." if MODE == "other" else "Beyond a reverse proxy."
            self._send(200, json.dumps({"short_name": name, "name": name, "description": about}, indent=2))
        elif self.path == "/api/v1/version":
            self._send(200, json.dumps(VERSIONS[MODE]))
        else:
            self._send(404, "404 page not found\n", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
