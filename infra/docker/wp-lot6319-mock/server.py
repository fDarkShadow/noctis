#!/usr/bin/env python3
"""WordPress with TaxCloud for WooCommerce, UPI QR Code Payment Gateway, Sunshine Photo Cart,
Atarim or Shown Connector (CVE-2025-67958, 67969, 67973, 67993, 68003).

MOCK_PLUGIN: the plugin slug. MOCK_MODE: vuln, patched (fixed behaviour and release), readme
(no handler reachable, affected release), catchall (every request answers the same 200 text).
MOCK_PREFIX: directory WordPress lives under.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PLUGIN = os.environ.get("MOCK_PLUGIN", "simple-sales-tax")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
# slug: (readme title, affected release, fixed release)
READMES = {
    "simple-sales-tax": ("TaxCloud for WooCommerce", "8.3.8", "8.4.0"),
    "upi-qr-code-payment-for-woocommerce": ("UPI QR Code Payment Gateway for WooCommerce", "1.5.1", "1.6.1"),
    "sunshine-photo-cart": ("Sunshine Photo Cart: Free Client Photo Galleries for Photographers", "3.5.6.2", "3.5.7.1"),
    "atarim-visual-collaboration": ("Visual Website Collaboration, Feedback & Project Management - Atarim",
                                    "4.2.1", "4.2.2"),
    # No fixed release exists; the patched mode stands for a future one.
    "shown-connector": ("Shown Connector", "1.2.10", "1.2.11"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        """The path below the WordPress directory, or None when outside of it."""
        if not self.path.startswith(PREFIX + "/"):
            return None
        return self.path[len(PREFIX):]

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "invalid request")
        route = self._route()
        title, old, new = READMES[PLUGIN]
        if route == f"/wp-content/plugins/{PLUGIN}/readme.txt":
            release = new if MODE == "patched" else old
            return self._send(200, f"=== {title} ===\nStable tag: {release}\n", "text/plain")
        if route and route.startswith("/wp-admin/") and MODE != "readme":
            return self._admin(route)
        self._send(404, "Not found")

    def _admin(self, route):
        vuln = MODE == "vuln"
        if PLUGIN == "simple-sales-tax" and route == "/wp-admin/admin-post.php?download_debug_report=1":
            if vuln:
                report = "### SST Settings               ###\n\n{\n    \"tc_id\": \"mock-id\",\n    \"tc_key\": \"mock-key\"\n}\n"
                return self._send(200, report, "application/octet-stream")
            return self._send(200)
        if PLUGIN == "shown-connector" and route == "/wp-admin/admin-post.php?action=oauth_callback":
            if vuln:
                location = f"http://wordpress.invalid{PREFIX}/wp-admin/admin.php?page=shown-connector"
                return self._send(302, headers=(("Location", location),))
            return self._send(302, headers=(("Location", f"{PREFIX}/wp-login.php"),))
        if route.startswith("/wp-admin/admin-ajax.php"):
            if PLUGIN == "atarim-visual-collaboration" and vuln and route.endswith("?action=wpf_website_users"):
                return self._send(200, "invalid request")
            return self._send(400, "0")
        self._send(200)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            return self._send(200, "invalid request")
        if PLUGIN == "upi-qr-code-payment-for-woocommerce" and self._route() == "/?wc-api=upiwc-payment":
            if MODE == "vuln":
                return self._send(500, "<p>Security cheeck failed!</p>")
            if MODE == "patched":
                return self._send(500, "<p>Mandatory fields are missing.</p>")
            return self._send(400, "-1")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
