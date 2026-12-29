#!/usr/bin/env python3
"""Readme mock for the SMS for WordPress, RTMKit and Hubbub Lite version tests.

MOCK_PRODUCT picks the plugin, MOCK_PREFIX installs WordPress in a subdirectory. MOCK_VARIANT: "other" answers with
another plugin's readme on the same path, "lagging" keeps an affected Stable tag above a fixed changelog entry. The patched SMS for WordPress release is hypothetical: none was published.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "hubbub")
PREFIX = os.environ.get("MOCK_PREFIX", "")
VARIANT = os.environ.get("MOCK_VARIANT", "")

# slug, readme title, last affected release, first fixed release
PLUGINS = {
    "hubbub": ("social-pug", "Hubbub Lite - Fast, free social sharing and follow buttons", "1.36.0", "1.36.1"),
    "rtmkit": ("rometheme-for-elementor", "RTMKit", "1.6.8", "2.0.0"),
    "sms4wp": ("sms4wp", "SMS for WordPress ", "1.1.8", "1.1.9"),
}
SLUG, TITLE, AFFECTED, FIXED = PLUGINS[PRODUCT]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != f"{PREFIX}/wp-content/plugins/{SLUG}/readme.txt":
            return self._send(404, "Not found")
        title = "Other Plugin" if VARIANT == "other" else TITLE
        version = AFFECTED if VULN_MODE else FIXED
        newest = FIXED if VARIANT == "lagging" else version
        # RTMKit writes its changelog headings as "Version x.y.z - date".
        heading = f"Version {newest} - 2026" if PRODUCT == "rtmkit" else f"= {newest} ="
        self._send(200, f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n{heading}\n* Changes.\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
