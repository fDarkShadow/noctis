#!/usr/bin/env python3
"""AstronRPA OpenResty gateway in front of the AI service (CVE-2026-108548). ASTRON_VARIANT: robot-down (auth service unreachable), catchall (every path answers 404 Not Found JSON)."""
import os
import re
import time
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

VULN = os.environ.get("ASTRON_MODE", "patched") == "vuln"
VARIANT = os.environ.get("ASTRON_VARIANT", "")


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

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode(errors="replace")

    def do_GET(self):
        if VARIANT == "catchall":
            return self._send(404, '{"detail":"Not Found"}', "application/json")
        if not urlsplit(self.path).path.startswith("/api/rpa-ai-service/"):
            return self._send(404, "Not Found")
        auth = self.headers.get("Authorization", "")
        if not auth:
            return self._send(401, '{"code":"4001","msg":"Missing SESSION\\/Token in request"}', "application/json")
        if VULN and auth.lower().startswith("bearer "):
            return self._send(404, '{"detail":"Not Found"}', "application/json")
        if VARIANT == "robot-down":
            return self._send(500, '{"code":"5000","message":"Internal Server Error: Auth service unavailable"}', "application/json")
        self._send(401, '{"code":"900001","message":"not login","data":null}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
