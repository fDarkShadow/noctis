#!/usr/bin/env python3
"""WordPress mock for the version feeds of two WPWeb plugins (static only).

MOCK_PRODUCT: vouchers | docket
MOCK_VERSION: announced release of the plugin
MOCK_MODE:    readme (readme.txt and public asset) | asset (public asset only)
              | libs (only a bundled library) | corever (the asset carries the WordPress version)
              | other (the plugin is absent; for docket, the free "Doket" plugin is there)
              | catchall (echoes every request)
MOCK_PREFIX mounts WordPress under a sub-directory.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "vouchers")
MODE = os.environ.get("MOCK_MODE", "readme")
VERSION = os.environ.get("MOCK_VERSION", "1.0.0")
PREFIX = os.environ.get("MOCK_PREFIX", "")
WP = "6.6.1"

# product: (slug, readme title, public asset)
PRODUCTS = {
    "vouchers": ("woocommerce-pdf-vouchers", "WooCommerce - PDF Vouchers", "includes/js/woo-vou-public.js"),
    "docket": ("woocommerce-collections", "Docket - WooCommerce Collections", "includes/templates/css/woo-cl-popup.css"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        slug, title, asset = PRODUCTS[PRODUCT]
        if MODE == "catchall":
            return self._send(200, f"<html>{title} Stable tag: {VERSION} {html.escape(unquote(self.path))}</html>")
        path = urlsplit(self.path).path
        if PREFIX:
            if not path.startswith(PREFIX + "/"):
                return self._send(404, "Not found")
            path = path[len(PREFIX):]
        free = "doket-collections-wishlist-for-woocommerce"
        if MODE == "other" and PRODUCT == "docket":
            slug, title, asset, version = free, "Doket Collections Wishlist", "includes/js/woo-cll-public.js", "1.0.1"
        else:
            version = VERSION
        installed = MODE != "other" or PRODUCT == "docket"
        if path == f"/wp-content/plugins/{slug}/readme.txt" and installed and MODE in ("readme", "other"):
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if path == "/":
            tags = f'<script src="/wp-includes/js/jquery/jquery.min.js?ver={WP}"></script>'
            if installed:
                base = f"{PREFIX}/wp-content/plugins/{slug}"
                tags += f'<script src="{base}/includes/js/select2.min.js?ver=1.0.0"></script>'
                if MODE != "libs":
                    tags += f'<link href="{base}/{asset}?ver={WP if MODE == "corever" else version}" />'
            return self._send(200, f"<html><head>{tags}</head><body>A WordPress site</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
