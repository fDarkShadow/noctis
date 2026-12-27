#!/usr/bin/env python3
"""WordPress public version pages for CVE-2024-32950, 32952, 33548, 33554 and 33562.

PRODUCT: mcm, maxaddons, woozone, core (XStore Core), theme (XStore) or other (unrelated site).
VERSION: release announced. SOURCE: readme (default), asset (front page ?ver= only),
libs (front page loads bundled libraries only) or theme (XStore style.css only).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "mcm")
VERSION = os.environ.get("VERSION", "")
SOURCE = os.environ.get("SOURCE", "readme")

PLUGINS = {
    "mcm": ("wp-media-category-management", "README.txt", "Plugin Name", "media categories"),
    "maxaddons": ("max-addons-pro-bricks", "readme.txt", "Max Addons Pro for Bricks", "Bricks elements"),
    "woozone": ("woozone", "readme.txt", "WZone - WooCommerce Amazon Affiliates", "affiliate products"),
    "core": ("et-core-plugin", "readme.txt", "XStore Core", "theme features"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        plugin = PLUGINS.get(PRODUCT)
        if plugin and SOURCE == "readme" and path == f"/wp-content/plugins/{plugin[0]}/{plugin[1]}":
            return self._send(200, f"=== {plugin[2]} ===\nStable tag: {VERSION}\n\n{plugin[3]}\n", "text/plain")
        style = path == "/wp-content/themes/xstore/style.css"
        if style and (PRODUCT == "theme" or (PRODUCT == "core" and SOURCE == "theme")):
            return self._send(200, f"/*\nTheme Name: XStore\nVersion: {VERSION}\n*/\n", "text/css")
        if path == "/":
            head = '<meta name="generator" content="WordPress 6.5" />'
            if plugin and SOURCE in ("asset", "libs"):
                base = f"/wp-content/plugins/{plugin[0]}/assets"
                head += f'<script src="{base}/js/swiper.min.js?ver=1.0.0"></script>'
                head += f'<link rel="stylesheet" href="{base}/vendor/select2/style.css?ver=1.2.0" />'
                if SOURCE == "asset":
                    head += f'<link rel="stylesheet" href="{base}/css/frontend-style.css?ver={VERSION}" />'
            return self._send(200, f"<html><head>{head}</head><body><h1>Shop</h1></body></html>")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
