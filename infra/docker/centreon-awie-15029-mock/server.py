#!/usr/bin/env python3
"""Mock of the Centreon platform versions API (CVE-2025-15029). Modes: vuln (AWIE 24.10.2), patched
(24.10.3), noawie (module absent, web 24.10.2)."""
import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AWIE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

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

    def do_GET(self):
        if self.path != "/centreon/api/latest/platform/versions":
            return self._send(404, "Not found", "text/plain")
        modules = {} if MODE == "noawie" else {"centreon-awie": {"version": "24.10.3" if MODE == "patched" else "24.10.2", "major": "24", "minor": "10"}}
        self._send(200, json.dumps({"web": {"version": "24.10.2"}, "modules": modules, "widgets": {}}, separators=(",", ":")))

if __name__ == "__main__":
    serve(Handler, HTTPServer)
