#!/usr/bin/env python3
"""Mock WordPress with the plugins of the lot 5176 tests."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

VULN = os.environ.get("LOT5176_MODE", "patched") == "vuln"
# "" full plugins, "noreflect": readme only, "nopro": Otter Blocks without the Pro add-on,
# "catchall": every unknown path answers 200 empty, "other": another product,
# "subdir": WordPress installed under /blog.
PROFILE = os.environ.get("LOT5176_PROFILE", "")


def readme(title, version):
    return "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Fixes\n" % (title, version, version)


def versions():
    magenet = "1.0.11" if VULN else "1.0.13"
    return {
        "website-article-monetization-by-magenet": (
            "=== Website Article Monetization By MageNet ===\nStable tag: trunk\n\n== Changelog ==\n\n"
            "= %s =\n* Fixes\n\n= 1.0.10 =\n* Bug fixes\n" % magenet),
        "360-product-rotation": readme("360 Product Rotation", "1.5.8" if VULN else "1.5.9"),
        "drm-protected-video-streaming": readme(
            "S3Player - WooCommerce & Elementor Integration", "4.2.1" if VULN else "4.2.2"),
        "otter-blocks": (
            "=== Otter Blocks &#8211; Gutenberg Blocks ===\nStable tag: trunk\n\n== Changelog ==\n\n"
            "##### [Version %s](https://example.invalid/compare) (2024-02-01)\n* Fixes\n\n"
            "##### [Version 2.6.2](https://example.invalid/compare) (2024-01-01)\n* Fixes\n" % ("2.6.3" if VULN else "2.6.4")),
    }


def esc(value):
    return value.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")


def slashed(value):  # WordPress magic quotes
    return value.replace("\\", "\\\\").replace('"', '\\"')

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
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        path = url.path
        if PROFILE == "other":
            return self._send(404, "Not found")
        if PROFILE == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "Not found")
            path = path[len("/blog"):]
        reflect = VULN and PROFILE != "noreflect"
        for slug, text in versions().items():
            if path == "/wp-content/plugins/%s/readme.txt" % slug:
                return self._send(200, text, "text/plain")
        if path == "/wp-content/plugins/360-product-rotation/includes/iframe.php":
            value = query.get("license_id", [""])[0]
            value = slashed(value) if reflect else esc(value)
            return self._send(200, "<div id='product3d' data-rotate-tool='{}'> </div>\n<script type=\"text/javascript\" "
                              "src=\"https://www.yofla.com/3d-rotate/app/cdn/get/rotatetool.js?id=%s\"></script>" % value)
        if path == "/s3frame":
            value = query.get("code", [""])[0]
            value = slashed(value) if reflect else esc(value)
            return self._send(404, "<div class=\"wp-block-drm-protected-video-streaming-drm-block s3bubble\" "
                              "data-code=\"%s\" data-woo=\"\"></div>" % value)
        if path == "/wp-content/plugins/otter-pro/otter-pro.php" and PROFILE != "nopro":
            return self._send(200, "")
        if PROFILE == "catchall":
            return self._send(200, "")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
