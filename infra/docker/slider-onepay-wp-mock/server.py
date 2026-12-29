#!/usr/bin/env python3
"""WordPress mock for the lot 6320 missing authorization tests.

MOCK_CASE picks the plugin (event-espresso, slider-templates, onepay, seo-booster, wanotifier).
MOCK_MODE: vuln, patched, inactive (vulnerable readme, plugin hooks not registered), legacy (onepay releases that print the
callback message on every page), asset (no readme, version only on the home page), libraries (no readme, only bundled or core
libraries carry a version), other (another product's readme) or catchall (answers every request the same way).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

CASE = os.environ.get("MOCK_CASE", "")
MODE = os.environ.get("MOCK_MODE", "patched")

# case -> (slug, readme file, title, vulnerable version, fixed version, front-end asset of the plugin)
PLUGINS = {
    "event-espresso": ("event-espresso-decaf", "readme.txt", "# Event Espresso - Event Registration & Ticketing Sales",
                       "5.0.37.decaf", "5.0.54.decaf", "modules/ticket_selector/assets/ticket_selector.css"),
    "slider-templates": ("slider-templates", "README.txt", "=== Slider Templates ===", "1.0.3", "1.0.4",
                         "public/css/slider-templates-public.css"),
    "onepay": ("onepay-payment-gateway-for-woocommerce", "readme.txt",
               "=== onepay Payment Gateway For WooCommerce ===", "1.1.2", "1.1.3", None),
    "seo-booster": ("seo-booster", "readme.txt", "=== SEO Booster ===", "7.3.2", "7.4.5", None),
    "wanotifier": ("notifier", "README.txt",
                   "=== Send Notifications from Woocommerce ===\nContributors: wanotifier", "2.7.13", "3.0.0",
                   "assets/css/frontend.css"),
}

THANKS = "<p><strong>Thank you for your order.</strong><br/>You will be redirected soon....</p>"
MARKUP = "text/html; charset=UTF-8"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct=MARKUP):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        slug, readme, title, old, fixed, asset = PLUGINS[CASE]
        if MODE == "catchall":
            return self._send(200, "<html><title>Welcome</title>" + THANKS + "Stable tag: 1.0</html>")
        version = fixed if MODE == "patched" else "1.0.4" if MODE == "legacy" else old

        if url.path == f"/wp-content/plugins/{slug}/{readme}":
            if MODE in ("asset", "libraries"):
                return self._send(404, "Not found")
            if MODE == "other":
                return self._send(200, "=== Other Plugin ===\nStable tag: 1.0\n", "text/plain")
            return self._send(200, f"{title}\nStable tag: {version}\n", "text/plain")

        if url.path == "/wp-admin/admin-ajax.php":
            # Only st_action=install is harmless on the real plugin: any other value must never be sent.
            action = query.get("st_action", [""])[0]
            if action not in ("", "install"):
                return self._send(500, "unexpected st_action")
            if CASE == "slider-templates" and action == "install" and MODE == "vuln":
                return self._send(200, "")
            return self._send(400, "0")

        if CASE == "onepay" and "merchant_transaction_id" in query:
            # an order number would change that order on the real plugin: the test must never send one.
            if query["merchant_transaction_id"] != [""]:
                return self._send(500, "unexpected order number")
            if MODE == "vuln" and "hash" in query:
                return self._send(200, THANKS)
            if MODE == "patched":
                return self._send(400, "Invalid order ID." if "hash" in query else "Invalid request parameters.")

        home = "<!DOCTYPE html>\n<html><head><title>Site</title>"
        if MODE == "asset" and asset:
            home += f'<link rel="stylesheet" href="/wp-content/plugins/{slug}/{asset}?ver={old}" />'
        if MODE == "libraries":
            home += ('<script src="/wp-includes/js/jquery/jquery.min.js?ver=1.0.3"></script>'
                     f'<script src="/wp-content/plugins/{slug}/vendor/swiper.min.js?ver=1.0.1"></script>'
                     f'<script src="/wp-content/plugins/{slug}/assets/js/select2.min.js?ver=2.7.0"></script>'
                     f'<script src="/wp-content/plugins/{slug}/assets/scripts/jquery.validate.min.js?ver=1.19.5"></script>')
        home += "</head><body>Home"
        if MODE == "legacy":
            home += THANKS
        return self._send(200, home + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
