#!/usr/bin/env python3
"""Mock of the PPOM readme, product list, product page and upload handler (CVE-2024-3962)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PPOM_MODE", "patched")  # vuln, patched, nonceless, hotfix, other


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        if MODE == "other":
            self._send(404, "Not found")
        elif self.path == "/wp-content/plugins/woocommerce-product-addon/readme.txt":
            version = os.environ.get("PPOM_VERSION") or ("32.0.19" if MODE == "patched" else "32.0.18")
            self._send(200, "=== PPOM - Product Addons & Custom Fields for WooCommerce ===\nStable tag: %s\n" % version, "text/plain")
        elif self.path.startswith("/?rest_route=/wc/store/v1/products"):
            self._send(200, '[{"permalink":"http:\\/\\/shop.example\\/product\\/mug\\/"}]', "application/json")
        elif self.path == "/product/mug/" and MODE != "nonceless":
            self._send(200, '<script>var ppom_file_vars = {"ppom_file_upload_nonce":"0123456789"};</script>')
        elif self.path == "/product/mug/":
            self._send(200, "<html><body>Mug</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        if MODE == "other" or self.path != "/wp-admin/admin-ajax.php" or "ppom_upload_file" not in body or "0123456789" not in body:
            self._send(400, "0")
        elif MODE in ("patched", "hotfix"):
            self._send(200, '{"status":"error","message":"File type not valid - "}', "application/json")
        else:
            self._send(200, '{"jsonrpc" : "2.0", "error" : {"code": 103, "message": "Failed to move uploaded file."}, "id" : "id"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
