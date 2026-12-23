#!/usr/bin/env python3
"""MindsDB Minds server health and settings (CVE-2026-73678).

MINDSDB_MODE: vuln (no auth) | patched (token required)
MINDSDB_VARIANT: "" | other (another product answering both paths)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MINDSDB_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MINDSDB_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if VARIANT == "other":
            return self._send(200, '{"status":"ok","server_version":"1.0"}', "application/json")
        if self.path == "/api/v1/health/":
            return self._send(200, '{"status":"ok","anton_available":true,"mode":"anton","server_version":"0.26.7",'
                              '"anton_version":"2.26.7","configReady":false}', "application/json")
        if self.path == "/api/v1/settings/":
            if not VULN:
                return self._send(401, '{"detail":"Unauthorized"}', "application/json")
            return self._send(200, '[{"key":"planning_provider","label":"Planning provider","description":"",'
                              '"is_sensitive":false,"is_set":true,"value":"anthropic","options":null}]', "application/json")
        self._send(404, '{"detail":"Not Found"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
