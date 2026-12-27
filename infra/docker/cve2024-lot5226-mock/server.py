#!/usr/bin/env python3
# Mock of the readme files of four WordPress plugins (MOCK_PRODUCT selects one).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PRODUCTS = {
    # slug: (readme file, title, vulnerable version, fixed version)
    "team-rosters": ("readme.txt", "Team Rosters", "4.7", "4.8"),
    "turbosmtp": ("README.md", "turboSMTP", "4.6", "4.7"),
    "unilevel-mlm-plan": ("readme.txt", "Unilevel MLM Plan", "5.2.2", "2.0"),
    "waymark": ("readme.txt", "Waymark ", "1.4.1", "1.5.0"),
}
MODE = os.environ.get("MOCK_MODE", os.environ.get("MOCK_DEFAULT", "patched"))
SLUG = os.environ.get("MOCK_PRODUCT", "team-rosters")
NAME, TITLE, VULN, FIXED = PRODUCTS[SLUG]
VERSION = os.environ.get("MOCK_VERSION") or (VULN if MODE == "vuln" else FIXED)
README = os.environ.get("MOCK_PREFIX", "") + f"/wp-content/plugins/{SLUG}/{NAME}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != README:
            return self._send(404, "Not found")
        if MODE == "other":
            return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n")
        self._send(200, f"=== {TITLE} ===\nTested up to: 6.7\nStable tag: {VERSION}\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
