#!/usr/bin/env python3
"""Add Product Frontend for WooCommerce. APF_MODE: vuln (1.0.8) | patched (1.0.9).
APF_VARIANT: old (1.0.6, open delete) | silent (actions blocked by a filter) | other (another plugin)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

VULN = os.environ.get("APF_MODE", "patched") == "vuln"
VARIANT = os.environ.get("APF_VARIANT", "")
BASE = "/wp-content/plugins/add-product-frontend-for-woocommerce/README.txt"


class Handler(Base):
    def do_GET(self):
        if urlsplit(self.path).path != BASE:
            return self._send(404, "Not found")
        name = "Frontend Product Form" if VARIANT == "other" else "Add Product Frontend for WooCommerce"
        version = ("1.0.6" if VARIANT == "old" else "1.0.8") if VULN else "1.0.9"
        self._send(200, f"=== {name} ===\nContributors: x\nStable tag: {version}\n")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        action = form.get("action", [""])[0]
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if VARIANT == "silent":
            return self._send(403, "Blocked")
        if VULN and VARIANT == "old" and action == "bytes_delete_product":
            return self._send(200, '{"status":false,"message":"There is an error to remove product"}')
        if VULN and action == "bytes_add_product_attributes":
            name = form.get("taxonomy", [""])[0]
            return self._send(200, f'<div class="woocommerce_attribute wc-metabox postbox closed ">\n<strong class="attribute_name">{name}</strong>\n</div>\n', "text/html")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
