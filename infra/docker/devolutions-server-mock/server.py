#!/usr/bin/env python3
# Mock of the anonymous Devolutions Server information endpoints (CVE-2026-138114).
# vuln: 2026.3.15.0. patched: 2026.3.16.0. DVLS_VERSION overrides, DVLS_MODE=other drops the product fields.
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DVLS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", reason=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code, reason)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        version = os.environ.get("DVLS_VERSION", "2026.3.15.0" if MODE == "vuln" else "2026.3.16.0")
        path = os.environ.get("DVLS_PATH", "/api/public-instance-information")
        if self.path != path:
            return self._send(200, "<!doctype html><title>Devolutions Server</title>", "text/html")
        data = {"version": version}
        if MODE != "other":
            data["publicKey"] = {"exponent": "010001", "modulus": "A7A49AE7A092"}
        self._send(200, json.dumps({"data": data, "result": 1}), "application/json; charset=utf-8")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
