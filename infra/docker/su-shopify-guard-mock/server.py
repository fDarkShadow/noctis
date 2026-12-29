#!/usr/bin/env python3
"""WordPress mock for Shortcodes Ultimate, Injection Guard and External Store for Shopify (CVE-2025 lot 6410).

LOT6410_PRODUCT: shortcodes-ultimate | injection-guard | wp-shopify
LOT6410_MODE: vuln | patched
LOT6410_VARIANT: "" | noreadme (wp-shopify: shortcode page only) | nopage (wp-shopify: readme only) |
                 subdir (install under /blog) | other (catch-all server echoing every request)
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCTS = {
    "shortcodes-ultimate": ("WP Shortcodes Plugin — Shortcodes Ultimate", "7.4.2", "7.4.3"),
    "injection-guard": ("Injection Guard", "1.2.7", "1.2.8"),
    "wp-shopify": ("WP Shopify", "1.5.3", "1.5.4"),
}
SLUG = os.environ.get("LOT6410_PRODUCT", "wp-shopify")
TITLE, OLD, FIXED = PRODUCTS[SLUG]
VULN = os.environ.get("LOT6410_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT6410_VARIANT", "")
PREFIX = "/blog" if VARIANT == "subdir" else ""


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
        url = urlsplit(self.path)
        if VARIANT == "other":
            self._send(200, "<html><title>Portal</title><body>" + self.path + "</body></html>")
        elif url.path == f"{PREFIX}/wp-content/plugins/{SLUG}/readme.txt" and VARIANT != "noreadme":
            version = OLD if VULN else FIXED
            self._send(200, f"=== {TITLE} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n", "text/plain")
        elif SLUG == "wp-shopify" and VARIANT not in ("nopage", "subdir") and url.path == "/":
            self._send(200, '<html><head><link rel="stylesheet" href="/wp-content/plugins/wp-shopify/css/front-styles.css?ver=1" /></head>'
                       '<body><a href="/shop/">Shop</a></body></html>')
        elif SLUG == "wp-shopify" and VARIANT not in ("nopage", "subdir") and url.path == "/shop/":
            product = parse_qs(url.query).get("product", [""])[0]
            if VULN:
                # WordPress slashes query values; the plugin keeps the quote.
                product = product.replace('"', '\\"')
            else:
                product = "".join(c for c in product.lower() if c.isalnum() or c in "-_")
            self._send(200, '<html><body><div class="wp-shopify-continue-shopping-wrapper">\n'
                       f'<iframe src="https://shop.example/products/{product}" class="wp-shopify-continue-shopping-iframe"></iframe>\n'
                       "</div></body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
