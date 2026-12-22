#!/usr/bin/env python3
"""ZITADEL SCIM mock (CVE-2026-32130)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("ZITADEL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path.split("?", 1)[0]
        parts = unquote(raw).split("/")
        if len(parts) != 5 or parts[1:3] != ["scim", "v2"] or parts[4] != "Users":
            return self._send(404, "Not Found")
        # "open" (no authentication anywhere) is another problem: the normal path must be refused.
        if MODE == "open" or (MODE == "vuln" and "%" in raw):
            return self._send(200, '{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],'
                              '"totalResults":0,"Resources":[]}', "application/scim+json")
        self._send(401, '{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],'
                   '"detail":"auth header missing","status":"401"}', "application/scim+json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
