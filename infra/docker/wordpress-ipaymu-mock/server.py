#!/usr/bin/env python3
"""WordPress + iPaymu for WooCommerce webhook mock (CVE-2026-0656): 2.0.2 (vuln) and 2.0.3 (patched) replies."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("IPAYMU_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            payload = {}
        if self.path != "/?wc-api=ipaymu_wc_gateway":
            self._send(404, "Not found")
        elif VULN:
            if not str(payload.get("id_order", "")).isdigit():
                self._send(400, "Invalid order ID")
            else:
                self._send(404, "Order not found")
        else:
            self._send(401, "Missing signature")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
