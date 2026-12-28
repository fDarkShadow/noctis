#!/usr/bin/env python3
"""WP Go Maps geocoding cache endpoint (CVE-2025-11307).

WPGMZA_MODE: vuln (9.0.47, empty query ends in a fatal error), patched (9.0.48),
stale_readme (old readme, fixed code), blocked (old readme, endpoint filtered),
other (another plugin's readme), catch_all (every path answers 500).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WPGMZA_MODE", "patched")
CRITICAL = ('<p>There has been a critical error on this website.</p><p><a href="https://wordpress.org/'
            'documentation/article/faq-troubleshooting/">Learn more about troubleshooting WordPress.</a></p>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catch_all":
            self._send(500, CRITICAL)
        elif self.path == "/wp-content/plugins/wp-google-maps/readme.txt":
            title = "Some Other Plugin" if MODE == "other" else "WP Go Maps (formerly WP Google Maps)"
            version = "9.0.48" if MODE == "patched" else "9.0.47"
            self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if MODE == "catch_all":
            return self._send(500, CRITICAL)
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        action = parse_qs(raw).get("action", [""])[0]
        if action != "wpgmza_store_nominatim_cache":
            self._send(400, "0")
        elif MODE == "blocked":
            self._send(403, "Forbidden")
        elif MODE == "vuln":
            self._send(500, CRITICAL)
        else:
            self._send(200, '{"success":0,"message":"First argument cannot be empty"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
