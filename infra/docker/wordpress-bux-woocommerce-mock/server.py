#!/usr/bin/env python3
"""WordPress + Bux Woocommerce mock (CVE-2025-60247): REST route list of the namespace and readme.

BUX_MODE: vuln (release 1.2.3, readme says 1.2.2) | patched (a release above 1.2.3)
MOCK_VARIANT: "" | inactive (readme only, no routes) | noreadme | other (another plugin's routes)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("BUX_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
NS = "other-api" if VARIANT == "other" else "bux-api"
ROUTES = {"namespace": NS, "routes": {
    f"/{NS}": {"methods": ["GET"]},
    f"/{NS}/update_order/(?P<id>\\d+)": {"methods": ["POST"]},
    f"/{NS}/update_credentials": {"methods": ["GET"]},
}}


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
        if self.path in ("/?rest_route=/bux-api", "/wp-json/bux-api") and VARIANT != "inactive":
            return self._send(200, json.dumps(ROUTES).replace("/", "\\/"), "application/json")
        if self.path == "/wp-content/plugins/bux-woocommerce/readme.txt" and VARIANT != "noreadme":
            version = "1.2.2" if VULN else "1.2.4"
            return self._send(200, f"=== Bux Woocommerce ===\nStable tag: {version}\n")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
