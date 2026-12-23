#!/usr/bin/env python3
"""WordPress mock for WP File Download, Everest Backup, Kids Care, payever and Booster.

LOT195_PRODUCT: wpfd | everest | kidscare | payever | booster
LOT195_MODE: vuln | patched
LOT195_VARIANT: "" | other (unrelated catch-all server) | core (asset suffix is the WordPress release)
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCTS = {
    "wpfd": ("asset", "wp-file-download", "WP File Download", "6.3.6", "6.3.7"),
    "everest": ("readme", "everest-backup", "Everest Backup - WordPress Cloud Backup", "2.3.13", "2.3.14"),
    "kidscare": ("theme", "kidscare", "Kids Care", "3.2.4", "3.2.5"),
    "payever": ("readme", "payever-woocommerce-gateway", "payever - WooCommerce Gateway", "4.8.2", "4.9.0"),
    "booster": ("readme", "woocommerce-jetpack", "Booster for WooCommerce", "8.4.0", "8.5.0"),
}
KIND, SLUG, TITLE, VULN_VERSION, FIXED_VERSION = PRODUCTS[os.environ.get("LOT195_PRODUCT", "everest")]
VERSION = VULN_VERSION if os.environ.get("LOT195_MODE", "patched") == "vuln" else FIXED_VERSION
VARIANT = os.environ.get("LOT195_VARIANT", "")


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
        if VARIANT == "other":
            # Unrelated server that echoes every request and answers 200 everywhere.
            self._send(200, "<html><title>Portal</title><body>" + self.path + "</body></html>")
        elif KIND == "readme" and path == f"/wp-content/plugins/{SLUG}/readme.txt":
            self._send(200, f"=== {TITLE} ===\nStable tag: {VERSION}\n", "text/plain")
        elif KIND == "theme" and path == f"/wp-content/themes/{SLUG}/style.css":
            self._send(200, f"/*\nTheme Name: {TITLE}\nVersion: {VERSION}\n*/\n", "text/css")
        elif KIND == "asset" and path == "/":
            core = VERSION if VARIANT == "core" else "6.8.2"
            base = f"/wp-content/plugins/{SLUG}/app/site"
            self._send(200, f'<html><head><meta name="generator" content="WordPress {core}" />'
                            f'<link rel="stylesheet" href="{base}/assets/css/front.css?ver={VERSION}" /></head></html>')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
