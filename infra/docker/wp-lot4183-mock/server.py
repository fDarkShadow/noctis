#!/usr/bin/env python3
# Shared WordPress mock for the lot 4183 plugin tests. WPL_PRODUCT picks the plugin, WPL_MODE vuln|patched the release,
# WPL_HANDLER (default "") changes the live behaviour: nocourse, fixed, blocked, inactive, catchall, redirect;
# WPL_VERSION overrides the announced release.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPL_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WPL_PRODUCT", "masteriyo")
PREFIX = os.environ.get("WPL_PREFIX", "")
HANDLER = os.environ.get("WPL_HANDLER", "")

PRODUCTS = {
    "masteriyo": ("learning-management-system", "Masteriyo LMS - eLearning Course Builder", "1.11.4", "1.11.5"),
    "stripe": ("checkout-plugins-stripe-woo", "Stripe Payments For WooCommerce by Checkout Plugins", "1.9.1", "1.9.2"),
    "wptravelly": ("tour-booking-manager", "WordPress Tour & Travel Booking Plugin for WooCommerce - WpTravelly", "1.7.6", "1.7.8"),
    "ticket-ultra": ("wp-ticket-ultra", "WP Ticket Ultra Help Desk & Support Plugin", "1.0.5", "1.0.6"),
    "newsletter": ("wp-newsletter-subscription", "WP Newsletter Subscription", "1.1", "1.2"),
}
SLUG, TITLE, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
TITLE = os.environ.get("WPL_TITLE", TITLE)
VERSION = os.environ.get("WPL_VERSION") or (VULN_VERSION if VULN else FIXED_VERSION)


def readme():
    if PRODUCT == "newsletter":
        return f"=== {TITLE}===\nContributors: x\n\n== Changelog ==\n\n= 1.0.0 =\n* first\n\n= {VERSION} =\n* last\n"
    return f"=== {TITLE} ===\nContributors: x\nStable tag: {VERSION}\n\n== Changelog ==\n= {VERSION} =\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if path == f"/wp-content/plugins/{SLUG}/readme.txt":
            return self._send(200, readme(), "text/plain")
        if path == "/" and "rest_route" in query and PRODUCT == "masteriyo":
            return self.masteriyo(query["rest_route"])
        if path == "/" and "wc-ajax" in query and PRODUCT == "stripe":
            return self.stripe(query["wc-ajax"])
        if path == "/":
            return self._send(200, "<html><body>home</body></html>")
        return self._send(404, "Not found")

    def masteriyo(self, route):
        no_route = '{"code":"rest_no_route","message":"No route was found","data":{"status":404}}'
        if HANDLER == "blocked":
            return self._send(403, '{"code":"rest_forbidden"}', "application/json")
        if HANDLER == "inactive":
            return self._send(404, no_route, "application/json")
        if route == "/wp/v2/mto-course":
            return self._send(200, "[]" if HANDLER == "nocourse" else '[{"id":17},{"id":21}]', "application/json")
        match = re.fullmatch(r"/masteriyo/v1/courses/(\d+)", route)
        if not match:
            return self._send(404, no_route, "application/json")
        secret = ',"post_password":"NOCTIS-MOCK-SECRET"' if VULN and HANDLER != "fixed" else ""
        body = f'{{"id":{match.group(1)},"name":"Course","access_mode":"open"{secret}}}'
        return self._send(200, body, "application/json")

    def stripe(self, action):
        crash = "<p>There has been a critical error on this website.</p>"
        if HANDLER == "redirect":
            return self._send(301, "", headers=[("Location", "https://example.invalid" + self.path)])
        if HANDLER == "catchall":
            return self._send(500, crash)
        if HANDLER == "blocked" and action.startswith("cpsw_"):
            return self._send(403, "Forbidden")
        if action != "cpsw_verify_payment_intent" or HANDLER == "inactive":
            return self._send(200, "")
        if VULN and HANDLER != "fixed":
            return self._send(500, crash)
        return self._send(302, "", headers=[("Location", PREFIX + "/checkout/")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
