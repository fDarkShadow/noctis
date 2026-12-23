#!/usr/bin/env python3
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DATACYCLE_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        page = '<html lang="en" data-i18n-digest="1f" data-holidays-country-code="at"><body><main>%s</main></body></html>'
        if VARIANT == "catchall":
            return self._send(200, page % "home", "text/html")
        if VARIANT == "other":
            page = "<html><body>%s</body></html>"
        traversal = self.path.startswith("/docs/..%2F")
        if traversal and MODE == "vuln" and self.path == "/docs/..%2FREADME.md":
            return self._send(200, page % "<h1>README</h1>", "text/html")
        if self.path in ("/docs", "/docs/", "/docs/overview"):
            return self._send(200, page % "<h1>Overview</h1>", "text/html")
        self._send(404, page % "not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
