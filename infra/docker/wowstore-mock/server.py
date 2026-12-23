#!/usr/bin/env python3
"""WowStore (product-blocks): vuln 4.4.3, patched 4.4.4, empty (vuln, no product), other."""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WOWSTORE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("utf-8", "replace")).items()}

    def do_GET(self):
        if MODE != "other" and self.path == "/wp-content/plugins/product-blocks/readme.txt":
            tag = "4.4.4" if MODE == "patched" else "4.4.3"
            self._send(200, "=== WowStore - Store Builder & Product Blocks for WooCommerce ===\nStable tag: %s\n" % tag)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        u = urlsplit(self.path)
        if MODE == "other" or parse_qs(u.query).get("rest_route") != ["/wopb/product-search"]:
            self._send(404, "Not found")
            return
        if MODE == "patched":
            self._json(200, [])
            return
        n = 2 if " OR (1=1 AND " in form.get("search", "") and MODE != "empty" else 0
        self._json(200, {"search": form.get("search", ""), "attr": "", "products": [{}] * n,
                         "total_product": n, "tax_terms": []})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
