#!/usr/bin/env python3
"""Web Plura Backup & Restore Manager readme (CVE-2026-42630). PLURA_PREFIX: WordPress sub-directory. PLURA_VARIANT: other (another plugin under the same path)."""
import os
import re
import time
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

VULN = os.environ.get("PLURA_MODE", "patched") == "vuln"
VARIANT = os.environ.get("PLURA_VARIANT", "")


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
        prefix = os.environ.get("PLURA_PREFIX", "")
        if urlsplit(self.path).path == prefix + "/wp-content/plugins/web-plura-backup-restore-manager/readme.txt":
            name = "Another Backup Tool" if VARIANT == "other" else "Web Plura Backup & Restore - Local Backups"
            ver = "0.2.25" if VULN else "0.2.27"
            return self._send(200, f"=== {name} ===\nStable tag: {ver}\n\n== Changelog ==\n\n= {ver} =\n* Release\n")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
