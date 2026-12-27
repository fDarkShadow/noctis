#!/usr/bin/env python3
"""Version files of the lot 5025 WordPress plugins and theme.

MODE: vuln or patched. PRODUCT: a slug below, or "other" (another product's version file under every slug).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("LOT5025_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")

# slug -> (version file, content, vulnerable version, later version)
PRODUCTS = {
    "pdf-poster": ("/wp-content/plugins/pdf-poster/readme.txt",
        "=== PDF Poster - PDF Embedder Plugin for WordPress ===\nStable tag: %s\n",
        "2.1.12", "2.1.18"),
    "crypto-airdrop": ("/wp-content/themes/crypto-airdrop/style.css",
        "/*\nTheme Name: Crypto AirDrop\nVersion: %s\n*/\n",
        "0.3.3", "0.3.4"),
    "wp-editor": ("/wp-content/plugins/wp-editor/readme.txt",
        "=== WP Editor ===\nStable tag: %s\n",
        "1.2.8", "1.2.9"),
    "woo-product-feed-pro": ("/wp-content/plugins/woo-product-feed-pro/readme.txt",
        "=== Product Feed PRO for WooCommerce ===\nStable tag: %s\n",
        "13.2.5", "13.2.6"),
    "mighty-addons": ("/wp-content/plugins/mighty-addons/readme.txt",
        "# Mighty Addons for Elementor\nStable tag: %s\n",
        "1.9.3", "1.9.4"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        for slug, (path, content, old, new) in PRODUCTS.items():
            if self.path != path:
                continue
            if PRODUCT == "other":
                return self._send(200, "=== Another product ===\nTheme Name: Another\nStable tag: 1.0.0\nVersion: 1.0.0\n")
            if PRODUCT == slug:
                return self._send(200, content % (old if VULN else new))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
