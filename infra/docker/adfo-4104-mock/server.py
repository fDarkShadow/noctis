#!/usr/bin/env python3
"""ADFO plugin README.txt (CVE-2024-4104). Modes (MOCK_MODE): vuln, patched, other (another plugin), subdir (vuln under /blog)."""
import os
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        prefix = "/blog" if MODE == "subdir" else ""
        if urlsplit(self.path).path != prefix + "/wp-content/plugins/admin-form/README.txt":
            return self._send(404, "Not found")
        name = "Other plugin" if MODE == "other" else "ADFO \u2013 Custom data in admin dashboard"
        version = "1.9.1" if MODE == "patched" else "1.9.0"
        self._send(200, "=== " + name + " ===\nStable tag: " + version + "\n", "text/plain; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
