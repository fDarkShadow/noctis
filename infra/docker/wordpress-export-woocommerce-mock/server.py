#!/usr/bin/env python3
"""WooCommerce export plugin (CVE-2024-31276). EXPORT_MODE: vuln, patched, inactive (files only, no AJAX action), blocked (admin-ajax forbidden), catchall (same JSON for any range)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("EXPORT_MODE", "patched")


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
        if self.path.split("?")[0] == "/wp-content/plugins/export-woocommerce/readme.txt" and MODE != "catchall":
            version = "2.0.9" if MODE == "patched" else "2.0.8"
            return self._send(200, "=== Products, Order & Customers Export for WooCommerce ===\nStable tag: " + version + "\n\n== Changelog ==\n\n= " + version + " =\n* notes\n")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
        if self.path != "/wp-admin/admin-ajax.php" or MODE == "blocked":
            return self._send(403, "Forbidden")
        if MODE == "inactive" or form.get("action") != ["alg_wc_export_admin_product_change_date_filter"]:
            return self._send(400, "0", "text/html")
        if MODE == "patched":
            return self._send(200, "", "text/html")
        known = form.get("value") == ["year"] or MODE == "catchall"
        start, end = ("2026-01-01", "2026-12-27") if known else ("", "")
        self._send(200, '{"start_date":"%s","end_date":"%s"}' % (start, end), "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
