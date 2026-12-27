#!/usr/bin/env python3
# Mock for the WP Smart Editor, cformsII, WOLF, Image Tag Manager and WPZOOM Shortcodes version tests
# (CVE-2024-22148, -22149, -22159, -22160, -22162). LOT_PRODUCT picks the plugin, LOT_MODE the build,
# LOT_VARIANT=other answers another plugin's readme at the same path.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "cforms")
VARIANT = os.environ.get("LOT_VARIANT", "")

# product -> (slug, readme title, vulnerable, fixed, Stable tag is "trunk")
PLUGINS = {
    "smart": ("wp-smart-editor", "=== WP Smart Editor ===\n", "1.3.3", "1.3.4", False),
    "cforms": ("cforms2", "=== cformsII ===\n", "15.0.5", "15.0.7", True),
    "wolf": ("bulk-editor", "=== WOLF - WordPress Posts Bulk Editor and Manager Professional ===\n", "1.0.8", "1.0.8.1", True),
    "itm": ("image-tag-manager", "=== Image Tag Manager ===\n", "1.5", "1.6", False),
    "wpzoom": ("wpzoom-shortcodes", "=== WPZOOM Shortcodes ===\n", "1.0.3", "1.0.6", True),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, content_type="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        slug, title, vulnerable, fixed, trunk = PLUGINS[PRODUCT]
        version = vulnerable if VULN else fixed
        if urlsplit(self.path).path != f"/wp-content/plugins/{slug}/readme.txt":
            return self.reply(404, "Not found")
        if VARIANT == "other":
            return self.reply(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
        if trunk:
            text = f"{title}Stable tag: trunk\n\n== Changelog ==\n\n= {version} =\n\n* fixes\n\n= 1.0 =\n"
        else:
            text = f"{title}Stable tag: {version}\n"
        self.reply(200, text, "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
