#!/usr/bin/env python3
# WordPress with User Frontend, WP Cookie Consent, WooCommerce PayPal Payments, WP Hotel Booking and PAYGENT
# (CVE-2025-14047, -14061, -14073, -14075, -14078): plugin readme files and the WP Hotel Booking lookup action,
# answering as WordPress with the 2.2.7 / 2.2.8 packages does.
# Modes: vuln, patched, other (another product's readme), readme_only (admin-ajax refused), catchall (empty 200
# to every POST), hook_removed (old readme, action not registered).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WP5_MODE", "patched")

# slug: (readme file, title, contributors, vulnerable release, fixed release)
PLUGINS = {
    "wp-user-frontend": ("readme.txt", "User Frontend", "wedevs", "4.2.4", "4.2.5"),
    "gdpr-cookie-consent": ("README.txt", "WP Cookie Consent", "wplegalpages", "4.0.7", "4.0.8"),
    "woocommerce-paypal-payments": ("readme.txt", "WooCommerce PayPal Payments", "paypal, woocommerce", "3.3.2", "3.4.0"),
    "wp-hotel-booking": ("readme.txt", "WP Hotel Booking", "thimpress, leehld", "2.2.7", "2.2.8"),
    "woocommerce-for-paygent-payment-main": ("readme.txt", "PAYGENT for WooCommerce", "artisan-workshop-1", "2.4.6", "2.4.7"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        for slug, (readme, title, contrib, old, new) in PLUGINS.items():
            if path == "/wp-content/plugins/" + slug + "/" + readme and MODE != "catchall":
                if MODE == "other":
                    title, contrib = "Another Plugin", "someone"
                version = new if MODE == "patched" else old
                text = ("=== " + title + " ===\nContributors: " + contrib + "\nStable tag: " + version
                        + "\n\n== Changelog ==\n\n= " + version + " =\n* Release.\n")
                return self._send(200, text, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if MODE == "catchall":
            return self._send(200, "")
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "readme_only":
            return self._send(403, "Forbidden")
        if MODE == "vuln" and form.get("action") == ["hotel_booking_fetch_customer_info"]:
            return self._send(200, "")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
