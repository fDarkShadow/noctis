#!/usr/bin/env python3
"""WordPress mock of lot 6530. MOCK_PRODUCT picks the plugin or theme, MOCK_VERSION the announced release,
MOCK_VARIANT: "" (normal), "assets" (no readme, version only in the home page), "libs" (only bundled libraries),
"other" (another product's readme or stylesheet), "echo" (every request answers "Ignoring webhook")."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
PRODUCT = os.environ.get("MOCK_PRODUCT", "wpem")
VARIANT = os.environ.get("MOCK_VARIANT", "")

# product: (slug, readme title, release of the vulnerable image, release of the patched image)
PRODUCTS = {
    "wpem": ("wp-events-manager", "WP Events Manager", "2.2.1", "2.2.2"),
    "memberful": ("memberful-wp", "Memberful - Membership Plugin", "1.75.0", "1.76.0"),
    "cbw": ("classic-widgets-with-block-based-widgets", "Classic Widgets with Block-based Widgets", "1.0.1", "1.0.2"),
    "javo": ("javo-core", "Javo Core", "3.0.0.266", "3.0.0.267"),
    "dricub": ("dricub-driving-school", "DriCub", "2.9", "3.0"),
}
SLUG, TITLE, VULN_VERSION, PATCHED_VERSION = PRODUCTS[PRODUCT]
VERSION = os.environ.get("MOCK_VERSION") or (VULN_VERSION if MODE == "vuln" else PATCHED_VERSION)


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

    def _home(self):
        asset = f"/wp-content/plugins/{SLUG}/assets/js/javo-core.js?ver={VERSION}"
        if VARIANT == "libs":
            asset = f"/wp-content/plugins/{SLUG}/assets/vendor/swiper/swiper.min.js?ver={VERSION}"
        tag = f'<script src="{asset}"></script>' if PRODUCT == "javo" and VARIANT in ("assets", "libs") else ""
        self._send(200, f"<html><head>{tag}</head><body>Home</body></html>", "text/html")

    def do_GET(self):
        path = urlsplit(self.path).path
        name = "Another Product" if VARIANT == "other" else TITLE
        if PRODUCT == "dricub":
            if path == f"/wp-content/themes/{SLUG}/style.css":
                return self._send(200, f"/*\nTheme Name: {name}\nVersion: {VERSION}\n*/\n", "text/css")
        elif path == f"/wp-content/plugins/{SLUG}/readme.txt" and VARIANT not in ("assets", "libs"):
            return self._send(200, f"=== {name} ===\nContributors: x\nStable tag: {VERSION}\n")
        if path == "/":
            return self._home()
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if VARIANT == "echo":
            return self._send(200, "Ignoring webhook")
        url = urlsplit(self.path)
        if PRODUCT == "memberful" and url.path == "/" and parse_qs(url.query).get("memberful_endpoint") == ["webhook"]:
            if MODE == "vuln":
                return self._send(200, "Ignoring webhook")
            return self._send(501, "Not Implemented", "text/html")
        if url.path == "/":
            return self._home()
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
