#!/usr/bin/env python3
"""LogScale health endpoint mock (GET /api/v1/status)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LOGSCALE_MODE", "patched")
VERSIONS = {"vuln": "1.228.1", "patched": "1.228.2"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/v1/status":
            return self._send(404, "{}")
        if MODE == "other":
            # another product with an affected-looking number and no LogScale build suffix
            return self._send(200, '{"status":"OK","version":"1.228.1"}')
        ver = os.environ.get("LOGSCALE_VERSION") or VERSIONS.get(MODE, VERSIONS["patched"])
        self._send(200, '{"status":"OK","version":"%s--build-6541--sha-9d584d6128"}' % ver)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
