#!/usr/bin/env python3
"""WordPress mock for Bit Assist, PostX, Simple Calendar, WeDesignTech Portfolio and HomeFix Elementor Portfolio.

LOT6574_PRODUCT: the plugin folder name
LOT6574_MODE: vuln | patched
LOT6574_VARIANT: "" | other (unrelated echoing server) | catchall (answers every POST alike) |
                 noactive (readme only) | noorders (Bit Assist without WooCommerce) |
                 loggedin (Bit Assist 1.5.11) | nodocs (no readme, probe only) |
                 asset (no readme, version on an asset) |
                 nogen (as asset, no generator tag, unversioned assets carry the WordPress release) | libs (no readme, only library assets)
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCTS = {
    "bit-assist": ("Chat Widget: Floating Customer Support Button - Bit Assist", "1.5.10", "1.6.0"),
    "ultimate-post": ("Post Grid Gutenberg Blocks for News, Magazines, Blog Websites - PostX", "5.0.3", "5.0.4"),
    "google-calendar-events": ("Simple Calendar - Google Calendar Plugin", "3.5.9", "3.6.0"),
    "wedesigntech-portfolio": ("WeDesignTech Portfolio", "1.0.3", "1.0.4"),
    "homefix-ele-portfolio": ("HomeFix Elementor Portfolio", "1.0.3", "1.0.4"),
}
SLUG = os.environ.get("LOT6574_PRODUCT", "bit-assist")
TITLE, VULN_VERSION, FIXED_VERSION = PRODUCTS[SLUG]
VULN = os.environ.get("LOT6574_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT6574_VARIANT", "")
VERSION = VULN_VERSION if VULN else FIXED_VERSION
if VARIANT == "loggedin" and VULN:
    VERSION = "1.5.11"

JSON = "application/json; charset=UTF-8"


def bit_answer(message, status):
    return ('{"status":"success","code":"SUCCESS","data":{"message":"%s","status_code":%d}}'
            % (message, status))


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
        path = urlsplit(self.path).path
        if VARIANT == "other":
            self._send(200, "<html><title>Portal</title><body>" + self.path + "</body></html>")
        elif path == f"/wp-content/plugins/{SLUG}/readme.txt" and VARIANT not in ("asset", "nogen", "libs", "nodocs"):
            self._send(200, f"=== {TITLE} ===\nStable tag: {VERSION}\n", "text/plain")
        elif VARIANT in ("asset", "nogen", "libs") and path == "/":
            base = f"/wp-content/plugins/{SLUG}"
            links = f'<script src="{base}/js/jquery.nicescroll.js?ver=2.0"></script>'
            links += f'<script src="{base}/js/shortcodes.js?ver=1.0"></script>'
            if VARIANT in ("asset", "nogen"):
                links += f'<link rel="stylesheet" href="{base}/css/front.css?ver={VERSION}" />'
            meta = '<meta name="generator" content="WordPress 6.8.2" />'
            if VARIANT == "nogen":
                meta = '<script src="/wp-includes/js/wp-emoji-release.min.js?ver=6.8.2"></script>'
                links += f'<script src="{base}/js/unversioned.js?ver=6.8.2"></script>'
            self._send(200, f'<html><head>{meta}{links}</head></html>')
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if VARIANT == "other":
            self._send(200, "<html><body>" + self.path + raw + "</body></html>")
        elif VARIANT == "noactive":
            self._send(403, "Forbidden")
        elif SLUG == "bit-assist" and (route == "/bit-assist/v1/orderDetails"
                                       or (VARIANT == "catchall" and route)):
            if VARIANT == "catchall":
                self._send(200, bit_answer("No order found", 404), JSON)
            elif not VULN or VARIANT == "loggedin":
                self._send(200, bit_answer("You must be logged in to view order details", 401), JSON)
            elif VARIANT == "noorders":
                self._send(200, bit_answer("WooCommerce not installed or active.", 404), JSON)
            else:
                self._send(200, bit_answer("No order found", 404), JSON)
        elif SLUG == "google-calendar-events" and url.path == "/wp-admin/admin-ajax.php":
            action = parse_qs(raw).get("action", [""])[0]
            if VARIANT == "catchall":
                self._send(200, '{"success":true,"data":""}', JSON)
            elif action != "simcal_default_calendar_draw_grid":
                self._send(400, "0")
            elif VULN:
                self._send(200, '{"success":true,"data":""}', JSON)
            else:
                self._send(200, '{"success":false,"data":"Calendar not found."}', JSON)
        elif route:
            self._send(404, '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}', JSON)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
