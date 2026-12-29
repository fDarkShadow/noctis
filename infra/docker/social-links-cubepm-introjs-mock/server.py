#!/usr/bin/env python3
# Mock of the readme files of five WordPress plugins (MOCK_PRODUCT selects one).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PRODUCTS = {
    # slug: (title line, vulnerable version, later version, extra line)
    "wp-social-links": ('=== WP Social Links ===', '0.3.1', '0.3.2', ''),
    "internal-links-generator": ('\ufeff=== Internal Links Generator ===', '4.7', '3.52', ''),
    "cubepm": ('=== Plugin Name ===', '1.0', '1.0.1', 'CubePM is a private messaging system that integrates right into the frontend of your site.'),
    "dx-sales-crm": ('\ufeff=== DX Sales CRM ===', '1.1', '1.1.1', ''),
    "wp-intro-js-tours": ('=== WP Intro.JS Plugin ===', '1.1', '1.1.1', ''),
}
MODE = os.environ.get("MOCK_MODE", os.environ.get("MOCK_DEFAULT", "patched"))
SLUG = os.environ.get("MOCK_PRODUCT", "wp-social-links")
TITLE, VULN, LATER, EXTRA = PRODUCTS[SLUG]
VERSION = os.environ.get("MOCK_VERSION") or (VULN if MODE == "vuln" else LATER)
README = os.environ.get("MOCK_PREFIX", "") + f"/wp-content/plugins/{SLUG}/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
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
            return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n")
        self._send(200, f"{TITLE}\nTested up to: 6.7\nStable tag: {VERSION}\n\n{EXTRA}\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
