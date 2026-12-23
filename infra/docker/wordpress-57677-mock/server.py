#!/usr/bin/env python3
"""Novalnet webhook of the WooCommerce gateway.

WPNN_MODE: vuln (12.10.3) | patched (12.10.4)
WPNN_VARIANT: "" | refused (sender rejected) | other (WordPress without the plugin)
"""
import os
import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("WPNN_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPNN_VARIANT", "")
VERSION = "12.10.3" if VULN else "12.10.4"
README = "/wp-content/plugins/woocommerce-novalnet-gateway/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == README and VARIANT != "other":
            self._send(200, "=== Novalnet Payment Gateway for WooCommerce ===\nStable tag: %s\n" % VERSION, "text/plain")
        elif path == "/":
            self._send(200, "<html><body>shop</body></html>")
        else:
            self._send(404, "Not found")

    def _json(self, message):
        self._send(200, json.dumps({"message": message}), "application/json")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != "/?wc-api=novalnet_callback" or VARIANT == "other":
            self._send(200, "<html><body>shop</body></html>")
        elif VARIANT == "refused" or self.headers.get("X-Forwarded-For") != "213.95.190.5":
            self._json("Unauthorised access from the IP 172.18.0.1")
        elif VULN and re.match(r'^a:1:\{s:5:"event";a:1:\{s:4:"type";s:\d+:"[A-Z]+";\}\}$', body):
            self._json("Required parameter(checksum) in the category(event) not received")
        else:
            self._json("Received data is not in the JSON format")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
