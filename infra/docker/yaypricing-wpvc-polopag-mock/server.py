#!/usr/bin/env python3
"""WordPress mock for five plugin tests.

WPL_PRODUCT picks the plugin, WPL_PREFIX a subdirectory install, WPL_VARIANT another case:
"other" (another plugin in the same folder), "readme" (only the readme answers),
"catchall" (every request gets the same success-looking answer).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPL_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WPL_PRODUCT", "")
PREFIX = os.environ.get("WPL_PREFIX", "")
VARIANT = os.environ.get("WPL_VARIANT", "")
NONCE = "0a1b2c3d4e"

# title, vulnerable version, fixed version
PRODUCTS = {
    "lazy-load-optimizer": ("Lazy Load Optimizer", "1.4.7", "1.4.8"),
    "lingotek-translation": ("Ray Enterprise Translation", "1.7.1", "1.7.2"),
    "wc-polo-payments": ("PoloPag - Pix Automático para Woocommerce", "2.0.9", "3.0.0"),
    "yaypricing": ("YayPricing - WooCommerce Dynamic Pricing & Discounts", "3.5.3", "3.5.4"),
    "wp-voting-contest": ("WP Voting Contest Lite", "5.8", "6.0"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, body):
        self._send(code, body, "application/json; charset=UTF-8")

    def do_GET(self):
        if VARIANT == "catchall":
            self._json(
                200,
                '{"success":true,"data_arr":[]} {"taxonomy":[],"new_taxonomy":{"category_name":""}}'
                f' wp.apiFetch.createNonceMiddleware( "{NONCE}" )',
            )
            return
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            self._send(404, "Not found")
            return
        path = url.path[len(PREFIX):]
        route = parse_qs(url.query).get("rest_route", [""])[0]
        title, old, new = PRODUCTS.get(PRODUCT, ("", "", ""))

        if path == f"/wp-content/plugins/{PRODUCT}/readme.txt" and title:
            if VARIANT == "other":
                title, old = "Another Plugin", "0.1"
            version = old if VULN else new
            self._send(200, f"=== {title} ===\nRequires at least: 5.0\nStable tag: {version}\n", "text/plain")
        elif VARIANT in ("other", "readme"):
            self._send(404, "Not found")
        elif PRODUCT == "yaypricing" and path == "/cart/":
            self._send(200, f'<html><script>wp.apiFetch.use( wp.apiFetch.createNonceMiddleware( "{NONCE}" ) );</script></html>')
        elif PRODUCT == "yaypricing" and path == "/" and route == "/yaydp/v1/page-data/customers":
            if self.headers.get("X-WP-Nonce") != NONCE:
                self._json(200, '{"success":false,"message":"Verify nonce failed"}')
            elif VULN:
                self._json(200, '{"success":true,"data_arr":[]}')
            else:
                self._json(200, '{"success":false,"message":"You have no permission to access customers data"}')
        elif PRODUCT == "wp-voting-contest" and path == "/" and route == "/wpvc-voting/v1/wpvccategoryfetch":
            if not VULN:
                self._json(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}')
            elif (self.headers.get("Authorize-Wpvc-Lite") == "noctis"
                  and "wpvc_freevoting_authorize=noctis" in (self.headers.get("Cookie") or "")
                  and self.headers.get("Authorize-Wpvc-Request") == "xmlhttprequest"):
                self._json(200, '{"taxonomy":[],"new_taxonomy":{"category_name":"","imgcontest":"photo"},"currentTerm":-1,"currentLayoutTerm":-1,"error_slug":{}}')
            else:
                self._json(200, '{"no_cheating":"You have no permission to access Voting contest"}')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
