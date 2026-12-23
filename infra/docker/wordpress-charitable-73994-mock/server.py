#!/usr/bin/env python3
"""Charitable (CVE-2026-73994). vuln: the debug ajax action answers anonymous requests.
patched: 1.8.12, "0". hidden: 1.8.11.3 with admin-ajax.php blocked. other: another plugin."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CHARITABLE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode(errors="replace")

    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/plugins/charitable/readme.txt":
            name = "Charity Addon for Elementor" if MODE == "other" else "Charitable - Donation & Fundraising Platform"
            version = "1.8.12" if MODE == "patched" else "1.8.11.3"
            return self._send(200, f"=== {name} ===\nContributors: WPCharitable\nStable tag: {version}\n", "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "hidden":
            return self._send(403, "Forbidden")
        if MODE == "vuln" and parse_qs(body).get("action") == ["charitable_update_debug_window_ajax"]:
            return self._send(200, '{"success":true,"data":"<textarea readonly>=================== CHARITABLE DEBUG '
                                   '===================\\n\\n<\\/textarea>"}', "application/json")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
