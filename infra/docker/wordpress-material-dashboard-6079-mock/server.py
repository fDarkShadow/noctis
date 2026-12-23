#!/usr/bin/env python3
"""material-dashboard mock for CVE-2026-6079.
Modes (AMD_MODE): vuln (1.4.10), patched (1.4.13), other (not WordPress), noroute (vuln release, AJAX refused), release2 (fixed, readme still announces an old-looking tag)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("AMD_MODE", "patched")
VERSIONS = {"vuln": "1.4.10", "noposts": "1.4.10", "noroute": "1.4.10", "patched": "1.4.13", "stale": "1.4.10", "release2": "1.4.13"}
TITLE = "Material Dashboard"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE in VERSIONS and self.path == "/wp-content/plugins/material-dashboard/readme.txt":
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSIONS[MODE]), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if (MODE not in ("vuln", "patched") or self.path != "/wp-admin/admin-ajax.php"
                or form.get("_ajax_target") != ["task_manager"]):
            return self._send(400, "0")
        if MODE == "vuln":
            self._send(200, '{"success":true,"data":{"msg":"Success","tasks":[],"has_more":false}}',
                       "application/json")
        else:
            self._send(200, '{"success":false,"data":{"msg":"Access denied"}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
