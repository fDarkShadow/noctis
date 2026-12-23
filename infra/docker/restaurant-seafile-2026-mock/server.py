#!/usr/bin/env python3
"""Mock for CVE-2026-54830, -54841, -54844 (WordPress plugins) and -56768 (Seafile).

LOT366_MODE=vuln|patched, LOT366_PRODUCT=rtb|vitepos|checkview|seafile,
LOT366_VARIANT=other (another product) | blocked (restaurant mode off) | catchall (same reply everywhere) | deactivated (readme left, no REST route) |
uppercase (README.txt) | notag (readme without a stable tag).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT366_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT366_PRODUCT", "rtb")
VARIANT = os.environ.get("LOT366_VARIANT", "")

READMES = {
    "rtb": ("restaurant-reservations", "Five Star Restaurant Reservations - WordPress Booking Plugin", "2.7.19", "2.7.20"),
    "vitepos": ("vitepos-lite", "Vitepos \u2013 Point of Sale (POS) for WooCommerce", "3.4.2", "3.4.3"),
    "checkview": ("checkview", "CheckView \u2013 Form & Checkout Testing", "2.1.0", "2.2.0"),
}
ORDERS = {"status": True, "msg": {"info": ["Order found"], "error": [], "warning": []},
          "data": {"page": 1, "limit": 1, "total": 0, "records": 0, "rowdata": [], "data": None}}
FORBIDDEN = {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.", "data": {"status": 401}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj), "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._json(200, ORDERS)
        if PRODUCT == "seafile":
            if url.path == "/api2/server-info/":
                if VARIANT == "other":
                    return self._json(200, {"version": "13.0.22", "features": ["other"]})
                return self._json(200, {"version": "13.0.22" if VULN else "13.0.23",
                                        "encrypted_library_version": 2, "features": ["seafile-basic"]})
            return self._send(404, "Not found")
        slug, title, old, new = READMES[PRODUCT]
        if VARIANT == "other":
            title = "Another Plugin"
        name = "README.txt" if VARIANT == "uppercase" else "readme.txt"
        if url.path == "/wp-content/plugins/%s/%s" % (slug, name):
            version = old if VULN else new
            tag = "" if VARIANT == "notag" else "Stable tag: %s\n" % version
            return self._send(200, "=== %s ===\nContributors: x\n%s\n== Description ==\nx\n\n"
                              "== Changelog ==\n\n= %s (2026-01-01) =\n- x\n" % (title, tag, version))
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if PRODUCT == "vitepos" and VARIANT not in ("other", "deactivated") and route:
            if route == "/vitepos/v1/restaurant/sync-order-list" and self.command == "POST":
                if VULN and VARIANT != "blocked":
                    return self._json(200, ORDERS)
                return self._json(401, FORBIDDEN)
            return self._json(404, {"code": "rest_no_route"})
        if VARIANT == "deactivated" and route:
            return self._json(404, {"code": "rest_no_route"})
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
