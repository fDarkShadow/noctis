#!/usr/bin/env python3
"""OpenC3 COSMOS JSON-RPC API (CVE-2025-68271). Modes: vuln, patched, slow (every answer is late), other (not COSMOS, but slow on demand)."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("OPENC3_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

    def do_GET(self):
        self._send(200 if self.path == "/" else 404, "<title>COSMOS</title>")

    def do_POST(self):
        body = self._body()
        if self.path != "/openc3-api/api":
            return self._send(404, "not found")
        m = re.search(r"sleep\((\d+)\)", body)
        if MODE == "slow":
            time.sleep(3)
        elif MODE in ("vuln", "other") and m:
            time.sleep(int(m.group(1)))
        name = "Other::AuthError" if MODE == "other" else "OpenC3::AuthError"
        return self._send(401, json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32500,
            "message": "Token is required", "data": {"class": name}}}), "application/json-rpc")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
