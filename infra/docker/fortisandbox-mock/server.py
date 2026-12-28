#!/usr/bin/env python3
"""FortiSandbox JSON-RPC mock (CVE-2026-25089 / CVE-2026-26083). Modes: vuln (4.4.8), v5 (5.0.3),\nfixed_old (4.4.9 still answering),\nv447 / v448 / v502 (CVE-2025-52436 boundaries), patched (session refused), other (another product)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SANDBOX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    VERSIONS = {"vuln": "v4.4.8,build0412,251007 (GA)", "v5": "v5.0.3,build0110 (GA)",
                "fixed_old": "v4.4.9,build0420 (GA)",
                "v447": "v4.4.7,build0405 (GA)", "v448": "v4.4.8,build0412 (GA)", "v502": "v5.0.2,build0100 (GA)"}

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != ("/fortisandbox/jsonrpc/" if MODE == "v5" else "/jsonrpc/"):
            self._send(404, "{}")
        elif MODE in self.VERSIONS:
            self._send(200, json.dumps({"result": {"status": {"code": 0, "message": "OK"}, "data": {
                "Version": ("" if MODE == "v5" else "FortiSandbox-VM ") + self.VERSIONS[MODE], "Serial-Number": "FSA-VM0000000000"}}}))
        elif MODE == "other":
            self._send(200, json.dumps({"Version": "Appliance v4.4.8", "Serial-Number": "X"}))
        else:
            self._send(200, json.dumps({"result": {"status": {"code": -11, "message": "No permission"}}}))

    def do_GET(self):
        self._send(404, "{}")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
