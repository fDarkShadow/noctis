#!/usr/bin/env python3
"""Mailu front routing of /internal/ paths (CVE-2026-149986).

MAILU_MODE:    vuln (the /api regex location captures /internal/...api...) | patched
MAILU_VARIANT: "" | catchall (every path returns the empty key list)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MAILU_MODE", "patched") == "vuln"
CATCHALL = os.environ.get("MAILU_VARIANT", "") == "catchall"
EMPTY = '{"data":{"selectors":[]}}\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if CATCHALL or (VULN and self.path.startswith("/internal/rspamd/vault/v1/dkim/") and "api" in self.path):
            self._send(200, EMPTY, "application/json")
        else:
            self._send(404, "Not Found")

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
