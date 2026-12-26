#!/usr/bin/env python3
"""Mock of the WordPress plugin YayExtra file upload (CVE-2024-7257).

YE_MODE     vuln (1.3.7) | patched (1.3.8, uploads ignored)
YE_VARIANT  "" | noexec (uploaded PHP returned as text) | no-store-api (products only on the shop page)
            | denyphp (403 on PHP files in uploads) | catchall (every path answers the same page) | other (another plugin's readme)
"""
import hashlib
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("YE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("YE_VARIANT", "")
FOLDER = "/wp-content/uploads/yaye_product_option_uploads/%s/" % hashlib.md5(b"yaye_file_upload_directory").hexdigest()
FILES = {}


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
        if VARIANT == "catchall":
            return self._send(200, "<html><body>welcome</body></html>")
        if self.path == "/wp-content/plugins/yayextra/readme.txt":
            name = "YayPricing" if VARIANT == "other" else "YayExtra - WooCommerce Extra Product Options"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "1.3.7" if VULN else "1.3.8"), "text/plain")
        if self.path.startswith("/?rest_route=/wc/store/v1/products"):
            if VARIANT == "no-store-api":
                return self._send(404, "Not found")
            return self._send(200, json.dumps([{"id": 10, "name": "thing"}]), "application/json")
        if self.path == "/?post_type=product":
            return self._send(200, '<a data-product_id="9" class="add_to_cart_button product_type_variable">Options</a><a class="add_to_cart_button product_type_simple" data-product_id="10">Add</a>')
        if self.path.startswith(FOLDER):
            if VARIANT == "denyphp":
                return self._send(403, "Forbidden")
            content = FILES.get(self.path[len(FOLDER):])
            if content is None:
                return self._send(404, "Not found")
            m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", content)
            if VARIANT == "noexec" or not m:
                return self._send(200, content, "text/plain")
            del FILES[self.path[len(FOLDER):]]
            return self._send(200, "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))))
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if VARIANT == "catchall":
            return self.do_GET()
        if VULN and self.path == "/?add-to-cart=10":
            m = re.search(r'name="option_field_data\[\d+\]\[\w+\]"; filename="([\w.-]+)"\r\n.*?\r\n\r\n(.*?)\r\n--', body, re.S)
            if m:
                FILES[m.group(1)] = m.group(2)
        return self._send(200, "<html><body>cart</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
