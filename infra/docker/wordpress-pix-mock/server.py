#!/usr/bin/env python3
"""WordPress Pix for WooCommerce mock (CVE-2026-3891). Nothing is written.

PIX_MODE: vuln, patched (1.6.0: no nonce endpoint, readme 1.6.0), vuln_readme (handler hidden,
readme 1.5.0), old (1.1.3, no handler), other (no plugin, admin-ajax answers 0).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("PIX_MODE", "patched")
NONCE = "a1b2c3d4e5"
README = "=== Pix for WooCommerce ===\nContributors: linknacional\nStable tag: %s\n"
PATH = "/wp-content/plugins/payment-gateway-pix-for-woocommerce/README.txt"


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

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def do_GET(self):
        if self.path == PATH and MODE != "other":
            return self._send(200, README % {"patched": "1.6.0", "old": "1.1.3"}.get(MODE, "1.5.0"))
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        p = parse_qs(body.decode("latin-1"))
        action = p.get("action", [""])[0]
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "vuln" and action == "lkn_pix_for_woocommerce_generate_nonce":
            return self._json(200, {"success": True, "data": {"nonce": NONCE, "action": p["action_name"][0]}})
        if MODE == "vuln" and action == "lkn_pix_for_woocommerce_c6_save_settings":
            if p.get("_ajax_nonce", [""])[0] != NONCE:
                return self._send(403, "-1")
            return self._json(200, {"success": False, "data": {"message": "Invalid settings data"}})
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
