#!/usr/bin/env python3
"""Paymob for WooCommerce payment callback (CVE-2026-15205).

PAYMOB_MODE: vuln (4.1.8) | patched (4.1.9)
PAYMOB_VARIANT: "" | noreadme (readme blocked) | unconfigured (callback fails) | echo (catch-all echoing the request)
"""
import os
import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("PAYMOB_MODE", "patched") == "vuln"
VARIANT = os.environ.get("PAYMOB_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/wp-content/plugins/paymob-for-woocommerce/readme.txt" and VARIANT != "noreadme":
            version = "4.1.8" if VULN else "4.1.9"
            return self._send(200, "=== Paymob for WooCommerce ===\nStable tag: %s\n" % version)
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if VARIANT == "echo":
            return self._send(200, raw)
        if self.path != "/?wc-api=paymob_callback&hmac=invalid":
            return self._send(404, "Not found")
        if VARIANT == "unconfigured":
            return self._send(500, "There has been a critical error on this website.")
        order = json.loads(raw)["obj"]["order"]["merchant_order_id"]
        match = re.match(r"^pixel' UNION SELECT CONCAT\(0x6e6f63746973,(\d+)\*(\d+)\)-- -A{11}$", order)
        value = "noctis%d" % (int(match[1]) * int(match[2])) if VULN and match else ""
        self._send(200, "can not verify order: %s" % value)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
