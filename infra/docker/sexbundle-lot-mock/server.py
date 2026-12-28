#!/usr/bin/env python3
"""readme.txt of five closed WordPress plugins (CVE-2025-23551 to 23555).

vuln mode serves the last published release, patched mode a later number (none was ever published).
LOT_LAYOUT: "other" = another plugin's readme at the same paths, with the same version numbers.
LOT_BASE: WordPress installed in a subdirectory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
LAYOUT = os.environ.get("LOT_LAYOUT", "plugin")
BASE = os.environ.get("LOT_BASE", "")

# slug: (title, tags, stable tag is "trunk", last release, later release)
PLUGINS = {
    "sexbundle": ("Plugin Name", "sexbundle, sexbundle network", False, "1.4", "1.5"),
    "texteller": ("Texteller", "sms, mobile registration", True, "1.3.0", "1.3.1"),
    "userbase-access-control": ("Userbase Access Control", "user access, control", True, "1.0", "1.1"),
    "off-page-seo": ("Off Page SEO", "seo, off page", True, "3.0.3", "3.0.4"),
    "ui-slider-filter-by-price": ("Ui Slider Filter By Price", "slider, shortcode slider", False, "1.1", "1.2"),
}


def readme(slug):
    title, tags, trunk, last, later = PLUGINS[slug]
    version = last if VULN else later
    if LAYOUT == "other":
        title, tags = "Another Plugin", "gallery"
    stable = "trunk" if trunk else version
    dot = "." if slug == "off-page-seo" else ""
    return (f"=== {title} ===\nTags: {tags}\nStable tag: {stable}\n\n== Changelog ==\n\n"
            f"= {version}{dot} =\n* Change\n\n= 0.9 =\n* Older change\n")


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
        for slug in PLUGINS:
            if self.path == f"{BASE}/wp-content/plugins/{slug}/readme.txt":
                return self._send(200, readme(slug))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
