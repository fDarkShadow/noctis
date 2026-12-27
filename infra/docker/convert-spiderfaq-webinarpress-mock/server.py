#!/usr/bin/env python3
"""WordPress sites serving the plugin of LOT5048_PRODUCT: readme.txt and, for SpiderFAQ, its vote endpoint.

LOT5048_VARIANT: "other" (another plugin under the same folder), "inactive" (SpiderFAQ installed but
not active) or "echo" (a server that repeats every query string, decoded) or "oldtitle" (an inactive
SpiderFAQ release with its earlier readme title).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT5048_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT5048_PRODUCT", "")
PREFIX = os.environ.get("LOT5048_PREFIX", "")
VARIANT = os.environ.get("LOT5048_VARIANT", "")

# slug: (readme title, last affected version, first unaffected version)
PRODUCTS = {
    "convert-post-types": ("Convert Post Types", "1.4", "1.5"),
    "spider-faq": ("SpiderFAQ", "1.3.2", "1.3.3"),
    "elex-woocommerce-dynamic-pricing-and-discounts": ("ELEX WooCommerce Dynamic Pricing and Discounts", "2.1.2", "2.1.3"),
    "wp-webinarsystem": ("Wordpress Webinar Plugin - WebinarPress", "1.33.10", "1.33.11"),
    "themify-ptb": ("Themify Post Type Builder", "2.1.0", "2.1.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        title, last_bad, fixed = PRODUCTS.get(PRODUCT, ("", "", ""))
        url = urlsplit(self.path)
        if VARIANT == "echo":
            self._send(200, f"<html>{unquote(self.path)}</html>", "text/html")
        elif url.path == f"{PREFIX}/wp-content/plugins/{PRODUCT}/readme.txt" and title:
            if VARIANT == "other":
                title = "Another Plugin"
            if VARIANT == "oldtitle":
                title = "Spider FAQ by WD - Responsive Spider FAQ plugin"
            self._send(200, f"=== {title} ===\nContributors: mock\nStable tag: {last_bad if VULN else fixed}\n\n== Description ==\n")
        elif url.path == f"{PREFIX}/wp-admin/admin-ajax.php":
            query = parse_qs(url.query)
            if PRODUCT != "spider-faq" or VARIANT or query.get("action") != ["wp_like"]:
                self._send(400, "0")
                return
            faq = query.get("show_hits", [""])[0]
            if not VULN:
                faq = "".join(c for c in faq.split(")")[0] if c.isdigit()) or "0"
            icons = f"{PREFIX}/wp-content/plugins/spider-faq/upload/ikon"
            self._send(200, f'<span class="likeimg" ><img onclick="like(,{faq},0)" class="like_img" '
                            f'src="{icons}/like_black.png"></span>', "text/html")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
