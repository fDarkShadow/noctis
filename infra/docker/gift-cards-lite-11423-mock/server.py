#!/usr/bin/env python3
"""WordPress + Ultimate Gift Cards for WooCommerce (lite) mock for CVE-2024-11423. Only the read-only lookup exists.
GC_MODE: vuln | patched | norest (3.0.6, REST API blocked) | catchall (answers 200 everywhere) | other."""
import json
import os
import time
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("GC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        version = "3.0.7" if MODE == "patched" else "3.0.6"
        if MODE == "catchall":
            return self._send(200, '{"code":"error","message":"not found"}', "application/json")
        if MODE != "other" and url.path == "/wp-content/plugins/woo-gift-cards-lite/readme.txt":
            return self._send(200, "=== Ultimate Gift Cards for WooCommerce - Create Gift Cards ===\nStable tag:  %s\n" % version, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        route = url.path == "/wp-json/gifting/get-giftcard" or parse_qs(url.query).get("rest_route") == ["/gifting/get-giftcard"]
        if not route or MODE in ("other", "norest"):
            return self.do_GET()
        if MODE == "catchall":
            return self.do_GET()
        if MODE == "vuln":
            return self._send(200, json.dumps({"code": "error", "message": "Coupon is not valid  Giftcard Coupon",
                                               "data": {"status": 404}}, separators=(",", ":")), "application/json")
        self._send(403, json.dumps({"code": "rest_forbidden", "message": "API keys are not set properly on your site.",
                                    "data": {"status": 403}}, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443
