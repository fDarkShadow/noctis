#!/usr/bin/env python3
"""WordPress sites for the CVE-2025-10658 / 10736 / 10746 / 11227 tests.

WP_PRODUCT: supportcandy, reviewx, give or dynamics.
WP_VERSION: vuln or patched.
WP_MODE: "" (normal), other (another plugin's readme, no routes), hidden (no readme),
         catchall (every path answers the same 200 page), nosite (ReviewX not connected).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "give")
VULN = os.environ.get("WP_VERSION", "patched") == "vuln"
MODE = os.environ.get("WP_MODE", "")

PLUGINS = {
    "supportcandy": ("supportcandy", "readme.txt", "SupportCandy - Helpdesk & Customer Support Ticket System", "3.3.7", "3.3.8"),
    "reviewx": ("reviewx", "README.txt", "ReviewX – WooCommerce Product Reviews", "2.2.10", "2.2.12"),
    "give": ("give", "readme.txt", "GiveWP - Donation Plugin and Fundraising Platform", "4.10.0", "4.10.1"),
    "dynamics": ("integrate-dynamics-365-crm", "readme.txt", "Integrate Dynamics 365 CRM", "1.0.9", "1.1.0"),
}

STATUS_BOX = ('<script>window.opener.reload_page_to_see_reflected_changes();</script>'
              '<div class="dcrm_test_connection__success">\n'
              '<div class="dcrm_test_connection__success-heading">Success</div>')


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

    def _json(self, code, value):
        self._send(code, json.dumps(value, separators=(",", ":")), "application/json")

    def _error(self, code, name, message):
        self._json(code, {"code": name, "message": message, "data": {"status": code}})

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        slug, readme, title, old, new = PLUGINS[PRODUCT]
        if url.path.startswith("/wp-content/plugins/"):
            if MODE == "hidden" or url.path != f"/wp-content/plugins/{slug}/{readme}":
                return self._send(404, "Not found")
            if MODE == "other":
                title, old = "Another Plugin", "1.0.0"
            version = old if VULN or MODE == "other" else new
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        route = query.get("rest_route", [""])[0]
        if url.path.startswith("/wp-json/"):
            route = url.path[len("/wp-json"):]
        if MODE != "other":
            if PRODUCT == "give" and route.startswith("/givewp/v3/"):
                return self._give(route.rsplit("/", 1)[1], query)
            if PRODUCT == "reviewx":
                if route == "/reviewx/api/v1/woo/review/rating/verification/label":
                    return self._reviewx()
                if route == "/":
                    return self._json(200, {"name": "Shop 🎉", "url": "http://shop.example/wp"})
                if route == "/wp/v2/users":
                    return self._json(200, [{"id": 1, "name": "Shop owner", "slug": "shopowner"}])
            if PRODUCT == "dynamics" and VULN and query.get("option") == ["dcrm_automatic_app_status"]:
                return self._send(200, STATUS_BOX)
        if url.path == "/" and not route:
            return self._send(200, "<html><body>Home</body></html>")
        return self._error(404, "rest_no_route", "No route was found.")

    def _give(self, kind, query):
        known = {"forms": ["publish", "draft", "pending", "private", "orphaned"],
                 "campaigns": ["active", "draft", "archived"]}
        if kind not in known:
            return self._error(404, "rest_no_route", "No route was found.")
        status = query.get("status[]", [""])[0]
        if status and status not in known[kind]:
            return self._error(400, "rest_invalid_param",
                               "status[0] is not one of " + ", ".join(known[kind]) + ".")
        if status == "draft" and not VULN:
            return self._error(401, "rest_forbidden", "You do not have permission.")
        return self._json(200, [])

    def _reviewx(self):
        # Vulnerable releases read the user name from the cookie without verifying it.
        # The hash is md5("http://shop.example/wp"); the administrator is "shopowner".
        cookie = unquote(self.headers.get("Cookie", ""))
        found = re.match(r"wordpress_logged_in_eb2fc7438e654a66344051a02060a02f=([^|]*)\|", cookie)
        if VULN and MODE != "nosite" and found and found.group(1) == "shopowner":
            return self._json(200, {"active": False})
        return self._error(401, "rest_forbidden", "Sorry, you are not allowed to do that.")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
