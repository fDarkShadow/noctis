#!/usr/bin/env python3
"""Mock for CVE-2025-62092 (woo-reviews-by-wiremo). WIREMO_MODE selects the behaviour."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

README = "=== Wiremo - Product Reviews for WooCommerce  ===\nStable tag: %s\n"
MODE = os.environ.get("WIREMO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/wp-content/plugins/woo-reviews-by-wiremo/readme.txt":
            version = {"patched": "1.5.6", "vuln_late": "1.4.99"}.get(MODE, "1.4.39")
            self._send(200, README % version, "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "catchall":
            self._send(200, "[]")
        elif self.path != "/?rest_route=/wiremo/v1/import" or MODE == "unconfigured":
            self._send(404, '{"code":"rest_no_route","data":{"status":404}}')
        elif MODE == "vuln" and json.loads(raw or b"{}").get("data") == {"response": []}:
            self._send(200, "[]")  # up to 1.4.70: reads data.response
        elif MODE == "vuln_late":  # 1.4.99: reads the top-level response, empty reply without it
            self._send(200, "[]" if json.loads(raw or b"{}").get("response") == [] else "")
        else:
            self._send(401, '{"code":"rest_forbidden","data":{"status":401}}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
