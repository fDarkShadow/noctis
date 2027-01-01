#!/usr/bin/env python3
"""WP CTA (easy-sticky-sidebar) mock for CVE-2025-8152.

CTA_MODE vuln: update_cta_status runs for visitors; patched: admin-ajax.php refuses it (400 "0").
CTA_VARIANT other: the same handler reply but another plugin's readme; catchall: the same JSON for every request;
anyaction: the WP CTA readme, but admin-ajax.php answers that JSON whatever the action; refused: the visitor handler
answers with a permission error.
CTA_BASE: WordPress install folder.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("CTA_MODE", "patched") == "vuln"
VARIANT = os.environ.get("CTA_VARIANT", "")
BASE = os.environ.get("CTA_BASE", "")
MISSING = '{"success":false,"error":"Sticky item not exists."}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        title = "Another Sidebar" if VARIANT == "other" else "WP CTA - Call To Action Plugin, Sticky CTA"
        if VARIANT == "catchall":
            self._send(200, MISSING, "application/json")
        elif urlsplit(self.path).path == BASE + "/wp-content/plugins/easy-sticky-sidebar/readme.txt":
            version = "1.6.0" if VULN else "1.7.4"
            self._send(200, f"=== {title} ===\nStable tag: {version}\n")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        action = parse_qs(data).get("action", [""])[0]
        if VARIANT == "catchall":
            self._send(200, MISSING, "application/json")
        elif urlsplit(self.path).path != BASE + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif VARIANT == "anyaction":
            self._send(200, MISSING, "application/json")
        elif VARIANT == "refused" and action == "update_cta_status":
            self._send(200, '{"success":false,"error":"Insufficient permissions."}', "application/json")
        elif VULN and action == "update_cta_status":
            self._send(200, MISSING, "application/json")
        else:
            self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
