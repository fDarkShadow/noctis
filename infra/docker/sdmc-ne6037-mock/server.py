#!/usr/bin/env python3
import os
import json
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("SDMC_MODE", "patched") == "vuln"
VARIANT = os.environ.get("SDMC_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        if self.path != "/cgi-bin/router.php" or "SYS.getRunning" not in body:
            self._send(404, "Not found")
            return
        version = "7.1.6.1.9_B9" if VULN else "7.1.12.2.44"
        if VARIANT == "old":
            version = "7.1.6.0.25"
        if VARIANT == "newer":
            version = "7.1.6.1.10"
        if VARIANT == "other":
            self._send(200, json.dumps({"softwareVersion": version}), "application/json")
            return
        self._send(200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"softwareVersion": version}}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
