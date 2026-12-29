#!/usr/bin/env python3
"""WordPress version markers for NPS computy, GMap Targeting, User Extra Fields, My Post Order and WP Mail.
PRODUCT picks one; MODE vuln|patched; VARIANT '' (readme.txt), 'asset' / 'libs' (User Extra Fields only:
?ver= of the plugin's own script / of bundled libraries), 'other' (nothing of the product) or 'foreign'
(another plugin's readme under the same slug)
or 'oldtitle' (the readme title of earlier releases, GMap Targeting and My Post Order)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
VARIANT = os.environ.get("VARIANT", "")

# product: (readme title, affected version, later version)
PLUGINS = {
    "nps-computy": ("NPS computy", "2.8.2", "2.8.3"),
    "gmap-targeting": ("GMap Targeting – Simple Targeting Inside Google Maps", "1.1.7", "1.1.8"),
    "my-posts-order": ("My Post Order", "1.2.1.1", "1.2.2"),
    "wp-mail": ("WP Mail", "1.3", "1.4"),
    "wp-user-extra-fields": ("User Extra Fields", "16.8", "16.9"),
}

OLD_TITLES = {"gmap-targeting": "Google Map Targeting", "my-posts-order": "My Posts Order"}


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
        path = self.path.split("?")[0]
        core = '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
        if VARIANT != "other" and PRODUCT in PLUGINS:
            title, old, new = PLUGINS[PRODUCT]
            ver = old if VULN else new
            base = f"/wp-content/plugins/{PRODUCT}/"
            if VARIANT in ("", "foreign", "oldtitle") and path == base + "readme.txt":
                who = {"": title, "oldtitle": OLD_TITLES.get(PRODUCT), "foreign": "Another Plugin"}[VARIANT]
                return self._send(200, f"=== {who} ===\nStable tag: {ver}\n")
            if VARIANT == "asset":
                core += f'<script src="{base}assets/js/frontend.js?ver={ver}"></script>'
                # a core library carrying the same number must not hide the plugin's version
                core += f'<script src="/wp-includes/js/jquery/ui/core.min.js?ver={ver}"></script>'
            if VARIANT == "libs":
                core += f'<script src="{base}assets/js/select2.min.js?ver=8.4.5"></script>'
                core += f'<script src="{base}vendor/swiper/main.js?ver=8.4.5"></script>'
        if path == "/":
            return self._send(200, f"<html><head>{core}</head><body>WordPress</body></html>", "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
