#!/usr/bin/env python3
"""Mock of a WordPress site with WP Activity Log (CVE-2026-54806). Modes: vuln (5.6.3.1),
patched (5.6.4), subdir (under /blog), other (another plugin's readme)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WSAL54806_MODE", "patched")
VERSION = "5.6.4" if MODE == "patched" else "5.6.3.1"
README = f"=== WP Activity Log ===\nContributors: Melapress\nStable tag: {VERSION}\n\n== Description ==\n"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        prefix = "/blog" if MODE == "subdir" else ""
        slug = "wp-security-audit-log-addon" if MODE == "other" else "wp-security-audit-log"
        if path == prefix + "/wp-content/plugins/" + slug + "/readme.txt":
            self._send(200, README, "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
