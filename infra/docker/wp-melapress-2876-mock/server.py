#!/usr/bin/env python3
"""Melapress Login Security temporary login handler (CVE-2025-2876).

MODE=vuln is 2.1.0 (admin-ajax.php runs monitor_admin_actions for anyone), patched is 2.1.1. VERSION overrides the
readme release, PREFIX installs WordPress in a folder, NAME serves the readme of another plugin. AJAX is "inactive"
(handler not loaded), "blocked" (403 from a filter) or "catchall" (empty 200 for any action)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
VERSION = os.environ.get("VERSION") or ("2.1.0" if VULN else "2.1.1")
PREFIX = os.environ.get("PREFIX", "")
NAME = os.environ.get("NAME", "MelaPress Login Security")
AJAX = os.environ.get("AJAX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == PREFIX + "/wp-content/plugins/melapress-login-security/readme.txt":
            self._send(200, f"=== {NAME} ===\r\nStable tag: {VERSION}\r\n", "text/plain")
        elif url.path != PREFIX + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif AJAX == "blocked":
            self._send(403, "Forbidden")
        elif AJAX == "catchall":
            self._send(200, "")
        elif VULN and AJAX != "inactive" and query.get("action") == ["enable_link"] and query.get("user_id"):
            self._send(200, "")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
