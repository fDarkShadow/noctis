#!/usr/bin/env python3
"""WordPress plugins Amelia, LearnPress, LTL Freight Quotes GlobalTranz, Netcash Pay Now and Japanized for WooCommerce
(CVE-2025-14720, -14798, -1483, -14880, -14886). Replies copied from the real plugins on WordPress.
LOT6472_MODE: vuln, patched, refused, later, blocked, noreadme, inactive, other, catchall."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("LOT6472_MODE", "patched")
VULN = MODE not in ("patched", "other")
# slug: (readme title, vulnerable version, fixed version)
PLUGINS = {
    "ameliabooking": ("Booking for Appointments and Events Calendar - Amelia", "1.2.38", "2.0"),
    "learnpress": ("LearnPress - WordPress LMS Plugin", "4.3.2.2", "4.3.2.5"),
    "ltl-freight-quotes-globaltranz-edition": ("LTL Freight Quotes \u2013 GlobalTranz Edition", "2.3.12", "2.3.13"),
    "netcash-pay-now-payment-gateway-for-woocommerce": ("Netcash WooCommerce Payment Gateway", "4.1.3", "4.1.4"),
    "woocommerce-for-japan": ("Japanized for WooCommerce ", "2.7.17", "2.8.5"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")), "application/json; charset=UTF-8")

    def do_GET(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        url = urlparse(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        if MODE == "other":
            return self._send(404, "Not found")
        parts = url.path.split("/")
        if len(parts) == 5 and parts[1:3] == ["wp-content", "plugins"] and parts[4] == "readme.txt" and parts[3] in PLUGINS:
            if MODE == "noreadme":
                return self._send(404, "Not found")
            title, old, new = PLUGINS[parts[3]]
            version = old if VULN else new
            if parts[3] == "learnpress" and MODE == "refused":
                version = "4.3.2.4"
            if parts[3] == "woocommerce-for-japan" and MODE == "later":
                version = "2.8.4"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        self.plugin(url.path, query, raw)

    do_POST = do_GET

    def plugin(self, path, query, raw):
        inactive = MODE == "inactive"
        route = query.get("rest_route", "")
        if route:
            if inactive:
                return self._json(404, {"code": "rest_no_route", "message": "No route was found matching the URL and request method.", "data": {"status": 404}})
            if route == "/paidy/v1/order" and self.command == "POST":
                return self.paidy(raw)
            if route.startswith("/learnpress/v1/users/"):
                return self.learnpress(route.rsplit("/", 1)[1])
            return self._json(404, {"code": "rest_no_route"})
        form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        if path == "/wp-admin/admin-ajax.php":
            if inactive:
                return self._send(400, "0")
            if query.get("action") == "wpamelia_api" and query.get("call") == "/square/refund" and self.command == "POST":
                return self.amelia()
            if form.get("action") == "engtz_wd_save_dropship" and form.get("dropship_city") == "!":
                if VULN:
                    return self._send(200, "false")
                return self._json(200, {"error": True, "message": "Unauthorized Access"})
            return self._send(400, "0")
        if query.get("wc-api") == "paynowcallback":
            if inactive:
                return self._send(400, "-1")
            if form.get("type") != "DEPOSITRECEIPT":
                return self._send(302, "", headers=[("Location", "/my-account//view-order/")])
            if VULN:
                return self._send(500, '<div class="wp-die-message"><p>There has been a critical error on this website.</p></div>')
            return self._send(400, '<div class="wp-die-message">Invalid payment notification: Missing transaction trace.</div>')
        self._send(404, "Not found")

    def amelia(self):
        if VULN:
            return self._json(409, {"message": "Cannot find payment", "data": {"success": False}})
        self._json(403, {"message": "Signature mismatch."})

    def learnpress(self, uid):
        if uid not in ("1", "2"):
            return self._json(404, {"code": "rest_user_invalid_id", "message": "Invalid user ID.", "data": {"status": 404}})
        if not VULN or MODE == "refused":
            return self._json(401, {"code": "rest_forbidden", "message": "Authentication required to access user information.", "data": {"status": 401}})
        # User 1 has no published content, as on a fresh site: only user 2 is readable.
        if uid == "1":
            return self._json(401, {"code": "rest_user_cannot_view", "message": "Sorry, you are not allowed to list users.", "data": {"status": 401}})
        self._json(200, {"id": 2, "name": "Jane Doe", "first_name": "Jane", "last_name": "Doe", "avatar_url": "", "social": {}})

    def paidy(self, raw):
        if not VULN:
            return self._json(403, {"code": "paidy_unauthorized", "message": "Missing signature header for Paidy webhook.", "data": {"status": 403}})
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        if not isinstance(data, dict) or data.get("payment_id") != "pay_0000000000000001":
            return self._json(404, {"code": "no_payment_id", "message": "Invalid author", "data": {"status": 404}})
        self._json(200, data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
