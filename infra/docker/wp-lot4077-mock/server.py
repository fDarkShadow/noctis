#!/usr/bin/env python3
"""WordPress plugin readme files: CoDesigner, Clone and WPvivid Backup (CVE-2024-4371, -10913, -10962).

LOT_MODE: vuln | patched | other (another product's readme under the same paths) |
oldtitle (affected release with an earlier readme title).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
OLD = MODE != "patched"

PLUGINS = {
    "woolementor": ("CoDesigner - WooCommerce Builder for Elementor", "4.4.1", "4.5"),
    "wp-clone-by-wp-academy": ("Clone", "2.4.6", "2.4.7"),
    "wpvivid-backuprestore": ("Migration, Backup, Staging - WPvivid", "0.9.107", "0.9.108"),
}

OLD_TITLES = {
    "woolementor": "Best WooCommerce Builder for Elementor: Customize Checkout, Shop and More",
    "wpvivid-backuprestore": "Backup & Migration - WPvivid Backup and Migration Plugin",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        for slug, (title, old, new) in PLUGINS.items():
            if self.path == "/wp-content/plugins/%s/readme.txt" % slug:
                version = old if OLD else new
                name = "Another Plugin" if MODE == "other" else title
                prefix = ""
                if MODE == "oldtitle" and slug in OLD_TITLES:
                    name, prefix = OLD_TITLES[slug], "\ufeff"
                return self._send(200, prefix + "=== %s ===\nContributors: lab\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* notes\n"
                                  % (name, version, version))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
