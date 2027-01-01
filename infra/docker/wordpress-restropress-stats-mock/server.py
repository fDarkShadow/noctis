#!/usr/bin/env python3
"""RestroPress mock for CVE-2025-62129.
Modes (RP_MODE): vuln and subdir (3.2.7, anonymous statistics), readme (3.2.7, request refused), patched (3.2.8),
catchall (same statistics for any action, no readme), other (another plugin, action unknown)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("RP_MODE", "patched")
PREFIX = "/wp" if MODE == "subdir" else ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(length).decode("utf-8", "replace"))

    def do_GET(self):
        if self.path == PREFIX + "/wp-content/plugins/restropress/readme.txt" and MODE != "catchall":
            title = "Other Food Menu" if MODE == "other" else "RestroPress - Online Food Ordering System"
            version = "3.2.8" if MODE == "patched" else "3.2.7"
            self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        action = self._form().get("action", [""])[0]
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif MODE == "catchall" or (MODE in ("vuln", "subdir") and action == "customers_data_filter"):
            self._send(200, '{"customer_count":"3","customer_percentage":"0.00","customer_count_last":"0"}',
                       "application/json; charset=UTF-8")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
