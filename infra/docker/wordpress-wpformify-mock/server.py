#!/usr/bin/env python3
"""wpformify mock for CVE-2026-6627.
Modes (WPFORMIFY_MODE): vuln (1.1.1), patched (1.1.2), other (not WordPress), noroute (vuln release, wp-admin refused), redirect (redirects everything)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WPFORMIFY_MODE", "patched")
VERSIONS = {"vuln": "1.1.1", "noposts": "1.1.1", "noroute": "1.1.1", "patched": "1.1.2", "stale": "1.1.1", "release2": "1.4.13"}
TITLE = "WPFormify – Stripe Payments with Form and Checkout"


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
        if MODE == "vuln" and self.path == "/wp-admin/admin-post.php?wpf_disconnect_global=true&mode=noctis":
            self.send_response(302)
            self.send_header("Location", "http://%s/wp-admin/admin.php?page=wpf-settings" % self.headers.get("Host"))
            self.send_header("Content-Length", "0")
            return self.end_headers()
        if MODE == "patched" and self.path.startswith("/wp-admin/admin-post.php"):
            return self._send(200, "")
        if MODE == "redirect":  # a site that sends every unknown URL to its login page
            self.send_response(302)
            self.send_header("Location", "/wp-login.php?redirect_to=wp-admin")
            self.send_header("Content-Length", "0")
            return self.end_headers()
        if MODE in VERSIONS and self.path == "/wp-content/plugins/wpformify/README.txt":
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSIONS[MODE]), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
