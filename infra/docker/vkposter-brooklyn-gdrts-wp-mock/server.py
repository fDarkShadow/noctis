#!/usr/bin/env python3
"""WordPress version pages for the lot 5028 cross-site scripting tests (PRODUCT picks one)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VARIANT = "vuln" if os.environ.get("LOT5028_MODE") == "vuln" else "patched"
PRODUCT = os.environ.get("PRODUCT", "other")
BEHAVIOR = os.environ.get("BEHAVIOR", "")

FILES = {
    "brooklyn": {
        "path": "/wp-content/themes/brooklyn/style.css",
        "vuln": "/*\nTheme Name: Brooklyn\nAuthor: United Themes\nVersion: 4.9.7.6\n*/\n",
        "patched": "/*\nTheme Name: Brooklyn\nAuthor: United Themes\nVersion: 4.9.7.7\n*/\n",
    },
    "utsc": {
        "path": "/wp-content/plugins/ut-shortcodes/readme.txt",
        "vuln": "=== Shortcodes by United Themes ===\nStable tag: 5.0.4\n",
        "patched": "=== Shortcodes by United Themes ===\nStable tag: 5.0.5\n",
    },
    "vkposter": {
        "path": "/wp-content/plugins/vk-poster-group/readme.txt",
        "vuln": "=== VK Poster Group ===\nStable tag: 5.5\n\n== Changelog ==\n= 2.0.3 =\n* fix version VK\n= 2.0.2 =\n* changes\n",
        "patched": "=== VK Poster Group ===\nStable tag: 5.5\n\n== Changelog ==\n= 2.0.4 =\n* fix version VK\n= 2.0.2 =\n* changes\n",
    },
    "honeypot": {
        "path": "/wp-content/plugins/honeypot-for-wp-comment/readme.txt",
        "vuln": "=== Honeypot for WP Comment ===\nStable tag: 2.2.3\n",
        "patched": "=== Honeypot for WP Comment ===\nStable tag: 2.2.4\n",
    },
    "gdrts": {
        "path": "/wp-content/plugins/gd-rating-system/readme.txt",
        "vuln": "=== GD Rating System ===\nContributors: GDragoN\nVersion: 3.5\nStable tag: trunk\n",
        "patched": "=== GD Rating System ===\nContributors: GDragoN\nVersion: 3.5.1\nStable tag: trunk\n",
    },
}

# Home page of a site that exposes no readme: plugin assets carry the version.
ASSETS = (
    '<link href="/wp-includes/css/dist/block-library/style.min.css?ver=5.0.1">'
    '<link href="/wp-content/plugins/ut-shortcodes/css/ut-shortcodes.css?ver=5.0.4">'
)
# Only bundled libraries and assets enqueued with the WordPress version: nothing to conclude.
LIBS = (
    '<link href="/wp-includes/css/dist/block-library/style.min.css?ver=5.0.1">'
    '<script src="/wp-content/plugins/ut-shortcodes/js/vendors/swiper.min.js?ver=4.4.2"></script>'
    '<script src="/wp-content/plugins/ut-shortcodes/js/magnific-popup.min.js?ver=1.1.0"></script>'
    '<link href="/wp-content/plugins/ut-shortcodes/css/ut-shortcodes.css?ver=5.0.1">'
)


# Same asset page on the fixed release.
FIXED_ASSETS = ASSETS.replace("ver=5.0.4", "ver=5.0.5")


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
        path = urlsplit(self.path).path
        doc = FILES.get(PRODUCT)
        if BEHAVIOR and path == "/":
            self._send(200, {"assets": ASSETS, "assets-fixed": FIXED_ASSETS}.get(BEHAVIOR, LIBS), "text/html")
        elif not BEHAVIOR and doc and path == doc["path"]:
            self._send(200, doc[VARIANT])
        elif path == "/":
            self._send(200, "<html><body>Just another WordPress site</body></html>", "text/html")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
