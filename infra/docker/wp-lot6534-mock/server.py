#!/usr/bin/env python3
"""WordPress sites for the lot 6534 checks.

LOT6534_PRODUCT picks aio, pms, surfer, ptable or peachpay, LOT6534_MODE vuln or patched,
LOT6534_PREFIX a sub-directory install. LOT6534_VARIANT: noroute (REST routes not registered),
noreadme (readme blocked), libs (no readme, only a bundled library on the home page),
soft404 (the readme path answers a 200 error page),
catchall (every path answers the same 200), other (another product).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT6534_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT6534_PRODUCT", "")
PREFIX = os.environ.get("LOT6534_PREFIX", "")
VARIANT = os.environ.get("LOT6534_VARIANT", "")

# product: (slug, readme title, vulnerable version, fixed version, front-end asset)
PRODUCTS = {
    "aio": ("change-wp-admin-login", "All In One Login — WordPress Login Security Plugin", "2.0.8", "2.0.9",
        ""),
    "pms": ("paid-member-subscriptions", "Paid Membership Subscriptions - Effortless Memberships", "2.15.9", "2.16.0",
        "assets/css/style-front-end.css"),
    "surfer": ("surferseo", "Surfer – WordPress Plugin", "1.6.4.574", "1.6.5.584",
        ""),
    "ptable": ("posts-data-table", "Posts Table with Search & Sort", "1.4.10", "1.4.11",
        ""),
    "peachpay": ("peachpay-for-woocommerce", "Payments Plugin and Checkout Plugin for WooCommerce", "1.117.4", "1.117.5",
        ""),
}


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

    def _json(self, code, body):
        self._send(code, body, "application/json; charset=UTF-8")

    def _rest(self, route):
        if VARIANT != "noroute":
            if PRODUCT == "ptable" and self.command == "GET" and route == "/barn2-setup-wizard/v1/posts-data-table/steps":
                if VULN:
                    return self._json(200, '{"success":true,"steps":[{"key":"welcome_free","label":"Welcome"}],"utm_prefix":""}')
                return self._json(401, '{"code":"rest_forbidden","message":"Authentication required.","data":{"status":401}}')
            if PRODUCT == "peachpay" and self.command == "POST" and route == "/peachpay/v1/order/status":
                if VULN:
                    return self._json(400, '{"success":false,"data":"Required field \\"order_id\\" was invalid or missing"}')
                return self._json(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}')
        self._json(404, '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}')

    def do_GET(self):
        if VARIANT == "catchall":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        if VARIANT == "other" or PRODUCT not in PRODUCTS:
            return self._send(404, "Not found")
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        slug, title, old, new, asset = PRODUCTS[PRODUCT]
        version = old if VULN else new
        route = parse_qs(url.query).get("rest_route")
        if path == "/" and route:
            return self._rest(route[0])
        if VARIANT not in ("noreadme", "libs", "soft404") and path == f"/wp-content/plugins/{slug}/readme.txt":
            contributors = "Contributors: peachpay\n" if PRODUCT == "peachpay" else ""
            return self._send(200, f"=== {title} ===\n{contributors}Stable tag: {version}\n\n== Changelog ==\n\n"
                                   f"= {version} =\n* Release.\n", "text/plain")
        if VARIANT == "soft404" and path.endswith("/readme.txt"):
            return self._send(200, "<html><head><title>Page not found</title></head></html>")
        if path == "/":
            tag = ""
            if asset:
                if VARIANT == "libs":
                    tag = f'<link href="/wp-content/plugins/{slug}/assets/libs/chosen/chosen.css?ver=1.0">'
                else:
                    tag = f'<link href="/wp-content/plugins/{slug}/{asset}?ver={version}">'
            return self._send(200, f"<html><head><title>Home</title>{tag}</head><body></body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
