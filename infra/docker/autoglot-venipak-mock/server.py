#!/usr/bin/env python3
"""WordPress readme mock for CVE-2025-24548/24551/24553/24554/24557.

LOT_PRODUCT picks the plugin; LOT_MODE: vuln (last affected release) | patched (first fixed
release) | other (every readme belongs to another plugin). LOT_SUBDIR serves WordPress there.
LOT_TITLE overrides the readme title (a former plugin name).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("LOT_MODE", "patched")
PRODUCT = os.environ.get("LOT_PRODUCT", "")
SUBDIR = os.environ.get("LOT_SUBDIR", "")

# product -> (slug, readme name, title, last affected version, first fixed version)
PLUGINS = {
    "autoglot": ("autoglot", "readme.txt", "Autoglot - Automatic Wordpress Translation", "2.4.7", "2.4.8"),
    "swatches": ("variations-radio-buttons-for-woocommerce", "readme.txt", "Radio Buttons and Swatches for WooCommerce", "1.1.20", "1.1.21"),
    "venipak": ("wc-venipak-shipping", "README.txt", "Shipping with Venipak for WooCommerce", "1.22.3", "1.22.4"),
    "awcode": ("awcode-toolkit", "readme.txt", "AWcode Toolkit", "1.0.14", "1.0.15"),
    "plaininventory": ("z-inventory-manager", "readme.txt", "PlainInventory - Inventory Management Plugin", "3.1.5", "3.1.6"),
}


def readme(title, version):
    return (
        "=== %s ===\r\nContributors: someone\r\nStable tag: %s\r\n\r\n== Changelog ==\r\n\r\n"
        "= %s =\r\nFixes.\r\n\r\n= 1.0 =\r\nFirst release.\r\n" % (title, version, version)
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        slug, name, title, old, new = PLUGINS.get(PRODUCT, ("", "", "", "", ""))
        title = os.environ.get("LOT_TITLE", title)
        if slug and self.path == "%s/wp-content/plugins/%s/%s" % (SUBDIR, slug, name):
            if MODE == "other":
                return self._send(200, readme("Akismet Anti-spam", "0.1"), "text/plain")
            return self._send(200, readme(title, old if MODE == "vuln" else new), "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
