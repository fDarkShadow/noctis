#!/usr/bin/env python3
"""Dokan + WooCommerce mock. DOKAN_MODE: vuln, patched, open, empty, echo, other."""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("DOKAN_MODE", "patched")
PREFIX = os.environ.get("DOKAN_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, separators=(",", ":"))
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, unquote(self.path), "text/plain")
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if MODE == "other" or url.path != PREFIX + "/":
            return self._send(404, "Not found", "text/plain")
        if route == "/wc/store/v1/products":
            items = [] if MODE == "empty" else [{"id": 12, "name": "Widget", "slug": "widget", "parent": 0, "type": "simple"}]
            return self._send(200, items)
        if route == "/wc/v3/products/12":
            # Like the real regex, only unencoded slashes of the raw address count.
            if MODE == "open" or (MODE == "vuln" and "/dokan/mcp/" in self.path):
                return self._send(200, {"id": 12, "name": "Widget", "purchase_note": "", "meta_data": []})
            return self._send(401, {"code": "woocommerce_rest_cannot_view",
                                    "message": "Sorry, you cannot view this resource.", "data": {"status": 401}})
        return self._send(404, {"code": "rest_no_route", "data": {"status": 404}})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
