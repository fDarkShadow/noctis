#!/usr/bin/env python3
"""Mock of a WordPress site running the JobWP plugin.

JOBWP_MODE: vuln (flaw answers), version (old readme, flaw blocked), patched, other (not this plugin).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JOBWP_MODE", "patched")
SLUG = "jobwp"
VERSION = {"vuln": "2.3.9", "version": "2.3.9"}.get(MODE, "2.4.0")
HEADER = "Some Other Plugin" if MODE == "other" else "JobWP"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _readme(self):
        self._send(200, f"=== {HEADER} ===\nContributors: x\nStable tag: {VERSION}\n\n== Description ==\n")

    def do_GET(self):
        if self.path == f"/wp-content/plugins/{SLUG}/readme.txt":
            self._readme()
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
