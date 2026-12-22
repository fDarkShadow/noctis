#!/usr/bin/env python3
"""Parse Server mock (CVE-2026-30941). PARSE_MODE: vuln (< 8.6.14) or patched; PARSE_APP_ID (default myAppId);
PARSE_MOUNT (default /parse). Replies copied from parseplatform/parse-server 8.6.13 and 8.6.14."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PARSE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def do_GET(self):
        if self.path.endswith("/health"):
            return self._send(200, {"status": "ok"})
        self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        body = self._body()
        if self.path != os.environ.get("PARSE_MOUNT", "/parse") + "/requestPasswordReset":
            return self._send(404, "Not Found", "text/plain")
        if self.headers.get("X-Parse-Application-Id") != os.environ.get("PARSE_APP_ID", "myAppId"):
            return self._send(403, {"error": "unauthorized"})
        data = json.loads(body or "{}")
        token = data.get("token")
        if not token and not data.get("email"):
            return self._send(400, {"code": 204, "error": "you must provide an email"})
        if MODE != "vuln" and token and not isinstance(token, str):
            return self._send(400, {"code": 162, "error": "token must be a string"})
        self._send(400, {"code": 125, "error": "you must provide a valid email string"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
