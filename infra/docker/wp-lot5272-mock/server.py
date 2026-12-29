#!/usr/bin/env python3
"""WordPress plugin readme mock for CVE-2024-5344 (The Plus Addons for Elementor Pro)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5272_VARIANT", "patched") == "vuln"
MODE = os.environ.get("LOT5272_MODE", "")
DIR = os.environ.get("LOT5272_DIR", "")

SLUG = "theplus_elementor_addon"
FREE = "the-plus-addons-for-elementor-page-builder"
TITLE = "The Plus Addons for Elementor Pro"
OLD, NEW = "5.5.6", "5.6.0"


def page(slug, ver, asset="assets/css/main/theplus.min.css"):
    return f'<html><head><link href="{DIR}/wp-content/plugins/{slug}/{asset}?ver={ver}"></head><body></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            # The same page for every URL, repeating the version line without the readme title.
            return self._send(200, f"<html><body>Welcome\nStable tag: {OLD}\n</body></html>")
        version = OLD if VULN else NEW
        if MODE == "free":
            # Only the free plugin, at an old release: never reported.
            if path == f"{DIR}/wp-content/plugins/{FREE}/readme.txt":
                return self._send(200, f"=== The Plus Addons for Elementor ===\nStable tag: {OLD}\n", "text/plain")
            if path == f"{DIR}/":
                return self._send(200, page(FREE, OLD))
        if MODE in ("assets", "libs", "core"):
            # No readme: only the asset suffix on the home page.
            if path == f"{DIR}/":
                if MODE == "libs":
                    return self._send(200, page(SLUG, "5.3.6", "assets/js/extra/swiper.min.js"))
                if MODE == "core":
                    return self._send(200, page(SLUG, "5.5.3") + '<script src="/wp-includes/js/wp-embed.min.js?ver=5.5.3"></script>')
                return self._send(200, page(SLUG, version))
        elif MODE != "free" and path == f"{DIR}/wp-content/plugins/{SLUG}/readme.txt":
            title = "Some Other Plugin" if MODE == "other" else TITLE
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
