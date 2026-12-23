#!/usr/bin/env python3
"""LiteLLM proxy Host header bypass mock (CVE-2026-49468): vuln, patched, open (no master key), catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LITELLM_MODE", "patched")
SETTINGS = '{"values":{"user_role":"internal_user_viewer","max_budget":null},"field_schema":{"description":"Default parameters"}}'
REFUSED = '{"error":{"message":"Authentication Error, No api key passed in.","type":"auth_error","param":"None","code":"401"}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/get/internal_user_settings":
            return self._send(404, '{"detail":"Not Found"}', "application/json")
        bypass = self.headers.get("Host", "").endswith("/?")
        if MODE in ("open", "catchall") or (MODE == "vuln" and bypass):
            return self._send(200, SETTINGS, "application/json")
        self._send(401, REFUSED, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
