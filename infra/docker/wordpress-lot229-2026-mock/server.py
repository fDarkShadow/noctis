#!/usr/bin/env python3
"""Mock of the readme.txt of four WordPress plugins (CVE-2026-102435, -120518, -120538, -120574).

L229_PRODUCT: plugin slug. L229_MODE: vuln (last affected release) or patched (next release; for a plugin
without a fix, a later release number). L229_PREFIX: WordPress sub-directory. L229_VARIANT=other: the path
serves another plugin's readme with an old version."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

# slug: (readme title, last affected release, fixed release)
PLUGINS = {
    'ultimate-addons-for-contact-form-7': ('Ultra Addons for Contact Form 7', '3.5.54', '3.5.55'),
    'buddypress-xprofile-image-field': ('BuddyPress XProfile Custom Image Field', '3.1.0', None),
    'easy-digital-downloads': ('Easy Digital Downloads', '3.7.2', '3.7.3'),
    'surecart': ('SureCart', '4.9.5', '4.9.6'),
}
SLUG = os.environ.get("L229_PRODUCT", "surecart")
PREFIX = os.environ.get("L229_PREFIX", "")
MODE = os.environ.get("L229_MODE", "patched")


def readme():
    title, affected, fixed = PLUGINS[SLUG]
    title = os.environ.get("L229_TITLE", title)  # title of older releases
    version = affected if MODE == "vuln" else (fixed or "3.2.0")
    if os.environ.get("L229_VARIANT") == "other":
        title, version = "Some Other Plugin", "1.0.0"
    return ("=== %s ===\nContributors: noctis\nStable tag: %s\nLicense: GPLv2 or later\n\n"
            "== Changelog ==\n\n= %s - October 1st, 2026 =\n* Release.\n\n= 1.0.0 =\n* First.\n") % (
        title, version, version)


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
        if urlsplit(self.path).path == PREFIX + "/wp-content/plugins/%s/readme.txt" % SLUG:
            return self._send(200, readme())
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
