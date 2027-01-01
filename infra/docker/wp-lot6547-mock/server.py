#!/usr/bin/env python3
"""WordPress with GS Portfolio for Envato, Post Cloner, Eupago Gateway for WooCommerce, Coupon
Affiliates or Sunshine Photo Cart (CVE-2025-62755, 62865, 62870, 62884, 62892).

MOCK_PLUGIN: the plugin slug. MOCK_MODE: vuln, patched (fixed release and behaviour), readme
(affected release, no handler reachable), display (PHP errors printed with HTTP 200), translated (as vuln, with a
non-English error page), broken (patched site where every AJAX call fails with 500), catchall (same 200 text everywhere).
MOCK_PREFIX: directory WordPress lives under.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

PLUGIN = os.environ.get("MOCK_PLUGIN", "post-cloner")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
# slug: (readme title, affected release, fixed release; for a plugin with no fix, a future one)
READMES = {
    "gs-envato-portfolio": ("GS Portfolio for Envato", "1.4.2", "1.4.3"),
    "post-cloner": ("Post Cloner", "1.0.0", "1.0.1"),
    "woo-coupon-usage": ("Coupon Affiliates", "7.2.0", "7.2.1"),
    "sunshine-photo-cart": ("Sunshine Photo Cart: Free Client Photo Galleries for Photographers", "3.5.3", "3.5.4"),
    "eupago-gateway-for-woocommerce": ("Eupago Gateway For Woocommerce", "4.7.1", "4.7.2"),
}
CRITICAL = "<p>There has been a critical error on this website.</p>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "invalid request")
        title, old, new = READMES[PLUGIN]
        if self.path == f"{PREFIX}/wp-content/plugins/{PLUGIN}/readme.txt":
            release = new if MODE in ("patched", "broken") else old
            return self._send(200, f"=== {title} ===\nStable tag: {release}\n", "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if MODE == "catchall":
            return self._send(200, "invalid request")
        if self.path != f"{PREFIX}/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "broken":
            return self._send(500, CRITICAL)
        action = parse_qs(body).get("action", [""])[0]
        if PLUGIN == "eupago-gateway-for-woocommerce" and action == "refund":
            if MODE == "vuln":
                return self._send(500, CRITICAL)
            if MODE == "translated":
                return self._send(500, '<p>Houve um erro cr\u00edtico neste site.</p>'
                                       '<p><a href="https://pt.wordpress.org/">Saiba mais.</a></p>')
            if MODE == "display":
                return self._send(200, "Fatal error: Uncaught Error: Call to a member function get_meta() "
                                       "on false in /var/www/wp-content/plugins/eupago-gateway-for-woocommerce/"
                                       "includes/hooks/hooks-refund.php:26")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
