#!/usr/bin/env python3
"""WordPress theme stylesheets and plugin readmes. MOCK_MODE: <vuln|patched|tagged|other>-<product>"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE, _, PRODUCT = os.environ.get("MOCK_MODE", "patched-xews").partition("-")

# kind, slug, file, name, vulnerable version, fixed (or next) version
PRODUCTS = {
    "xews": ("theme", "xews-lite", "style.css", "Xews Lite", "1.0.9", "1.1.0"),
    "ebay": ("plugin", "product-lister-ebay", "README.txt", "Product Lister for eBay", "3.1.1", "3.1.2"),
    "opstore": ("theme", "opstore", "style.css", "Opstore", "1.4.5", "1.4.6"),
    "cfv": ("plugin", "checkout-field-visibility-for-woocommerce", "README.txt",
            "Checkout Field Visibility for eCommerce", "1.3.0", "1.4.0"),
    "envato": ("plugin", "license-envato", "readme.txt", "License For Envato", "1.0.0", "1.1.0"),
}


def readme(name, version):
    if PRODUCT != "cfv" or MODE == "tagged":
        if MODE == "tagged":
            version = "2.0.0"
        return "=== %s ===\nStable tag: %s\n\n== Description ==\n%s\n" % (name, version, name)
    # Releases before 2.0.0: the tag is "trunk" and the changelog lists the versions.
    entries = ["1.0.0", "1.2.3", version]
    log = "".join("= %s =\n\n* Changes.\n\n" % v for v in entries)
    return "=== %s ===\nStable Tag: trunk\n\n== Changelog ==\n\n%s" % (name, log)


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
        kind, slug, leaf, name, old, new = PRODUCTS[PRODUCT]
        if self.path.split("?", 1)[0] != "/wp-content/%ss/%s/%s" % (kind, slug, leaf):
            return self._send(404, "Not found")
        if MODE == "other":
            # Same directory, another product.
            name = "Another Shop Kit"
        version = new if MODE == "patched" else old
        if kind == "theme":
            self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (name, version), "text/css")
        else:
            self._send(200, readme(name, version))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
