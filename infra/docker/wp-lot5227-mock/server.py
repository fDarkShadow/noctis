#!/usr/bin/env python3
# Mock of the WordPress plugin readmes of CVE-2024-12334 (WC Affiliate), -12337 (Shipping via Planzer),
# -12338 (Website Toolbox), -12339 (Digihood HTML Sitemap) and -12384 (Binary MLM). MOCK_PRODUCT picks one.
# The title, Stable tag and changelog headings are those of the official packages; Digihood has no fixed
# release, so its patched readme is an invented 3.1.2. MOCK_MODE "other" serves another product's readme, "oldname" (Website Toolbox) the
# affected 1.4 readme, under the name the plugin had then.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "wa")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
VARIANT = os.environ.get("MOCK_IMAGE", "patched")

# key: (slug, vuln (title, Stable tag, changelog), patched (title, Stable tag, changelog))
WA = "WC Affiliate \u2013 A Complete WooCommerce Affiliate Plugin"
PRODUCTS = {
    "wa": ("wc-affiliate",
           (WA, "2.4", ["v2.4 \u2014 2025-01-04", "v2.3.9 \u2014 2024-12-08"]),
           (WA, "2.5", ["v2.5 \u2014 2025-01-17", "v2.4 \u2014 2025-01-04"])),
    "pz": ("wc-planzer-shipping",
           ("Shipping via Planzer for WooCommerce", "1.0.25", ["0.0.1 2021-11-02", "0.0.2 2021-11-29"]),
           ("Shipping via Planzer for WooCommerce", "1.0.26", ["0.0.1 2021-11-02", "0.0.2 2021-11-29"])),
    "wt": ("website-toolbox-forums",
           ("Website Toolbox Community", "2.0.1", ["2.0.1", "2.0.0"]),
           ("Website Toolbox Community", "2.0.2", ["2.0.2", "2.0.1"])),
    "dh": ("wedesin-html-sitemap",
           ("Digihood HTML Sitemap", "3.1.0", ["3.10 (2024-07-15)", "3.00 (2023-07-13)"]),
           ("Digihood HTML Sitemap", "3.1.2", ["3.10 (2024-07-15)", "3.00 (2023-07-13)"])),
    "bm": ("woo-binary-mlm",
           ("Binary MLM Woocommerce", "5.0.3", []),
           ("Binary MLM For WooCommerce", "2.1", [])),
}
SLUG, VULN, FIXED = PRODUCTS[PRODUCT]
README = f"{PREFIX}/wp-content/plugins/{SLUG}/readme.txt"


def readme():
    title, version, log = FIXED if VARIANT == "patched" else VULN
    if MODE == "other":
        title, version, log = "Some Other Product", "0.1", ["0.1"]
    if MODE == "oldname":
        title, version, log = "Forums by Website Toolbox", "1.4", ["1.4"]
    changes = "".join(f"= {h} =\n* Changes\n\n" for h in log)
    return f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n{changes}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == README:
            return self._send(200, readme(), "text/plain; charset=utf-8")
        if path == f"{PREFIX}/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
