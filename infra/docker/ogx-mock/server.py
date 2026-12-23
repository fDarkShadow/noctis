#!/usr/bin/env python3
"""OGX API mock (CVE-2026-85666).

OGX_MODE=vuln: version 1.3.1, POST /v1/responses requests the MCP server_url.
OGX_MODE=patched: version 2.0.0, the server_url is never requested.
OGX_MODE=public: a fixed version that still requests a public server_url.
OGX_MODE=other: another API that answers /v1/version with an old number.
OGX_MODE=auth: an old OGX that asks for authentication on the provider list.
"""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OGX_MODE", "patched")
VERSION = os.environ.get("OGX_VERSION", "2.0.0" if MODE in ("patched", "public") else "1.3.1")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/v1/version":
            self._send(200, {"version": VERSION})
        elif self.path == "/v1/providers" and MODE == "auth":
            self._send(401, {"error": {"message": "Authentication required"}})
        elif self.path == "/v1/providers" and MODE != "other":
            self._send(200, {"data": [{"api": "inference", "provider_id": "vllm", "provider_type": "remote::vllm"}]})
        else:
            self._send(404, {"detail": "Not Found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        if self.path != "/v1/responses" or MODE == "other":
            self._send(404, {"detail": "Not Found"})
            return
        if MODE in ("vuln", "public"):
            try:
                for tool in json.loads(raw).get("tools", []):
                    urllib.request.urlopen(tool["server_url"], data=b"{}", timeout=5).read()
            except Exception:
                pass
        self._send(500, {"error": {"message": "Internal server error: An unexpected error occurred."}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
