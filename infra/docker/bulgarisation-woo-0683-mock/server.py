#!/usr/bin/env python3
"""Bulgarisation for WooCommerce courier label mock (CVE-2024-0683).

BULGARISATION_MODE
  vuln              3.0.14 with the Speedy courier enabled: its anonymous label action dies on order 0
  nocourier         3.0.14 with no courier enabled: every action is refused
  patched           3.0.15: the anonymous label actions are gone
  patched_allfail   3.0.15 where every AJAX request answers 500
  other             not WordPress"""
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BULGARISATION_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        if MODE != "other" and self.path == "/wp-content/plugins/bulgarisation-for-woocommerce/readme.txt":
            version = "3.0.15" if MODE.startswith("patched") else "3.0.14"
            self._send(200, "=== Bulgarisation for WooCommerce ===\nContributors: mock\nStable tag: " + version + "\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        action = parse_qs(self._body()).get("action", [""])[0]
        if self.path != "/wp-admin/admin-ajax.php" or MODE == "other":
            self._send(404, "Not found")
        elif MODE == "patched_allfail" or (MODE == "vuln" and action == "woo_bg_speedy_generate_label"):
            self._send(500, "<p>There has been a critical error on this website.</p>")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
