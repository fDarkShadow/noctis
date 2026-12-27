#!/usr/bin/env python3
"""WordPress mock for the active tests of CVE-2024-43144, CVE-2024-43917 and CVE-2024-37094.

WPL_PRODUCT ccb | wishlist | masterstudy; WPL_MODE vuln | patched.
WPL_PREFIX  directory WordPress lives under (default "").
WPL_PROBE   "off" serves only the readme (no order token, no open route), for the version fallback.
WPL_CATCHALL "1" answers every POST with "-1" and no delay (control for the MasterStudy test).
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WPL_PRODUCT", "ccb")
VULN = os.environ.get("WPL_MODE", "patched") == "vuln"
PREFIX = os.environ.get("WPL_PREFIX", "")
CATCHALL = os.environ.get("WPL_CATCHALL", "") == "1"
PROBE = os.environ.get("WPL_PROBE", "") != "off"

README = {
    "ccb": ("cost-calculator-builder", "Cost Calculator Builder", "3.2.15", "3.2.16"),
    "wishlist": ("ti-woocommerce-wishlist", "TI WooCommerce Wishlist", "2.8.2", "2.9.0"),
    "masterstudy": ("masterstudy-lms-learning-management-system", "MasterStudy LMS", "3.2.12", "3.2.13"),
}
SLEEP = re.compile(r"SLEEP\(IF\((\d+)\*(\d+)=(\d+),(\d+),0\)\)")


def delay(sql):
    m = SLEEP.search(sql)
    if VULN and m and int(m[1]) * int(m[2]) == int(m[3]):
        time.sleep(min(int(m[4]), 10))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, value):
        self._send(code, json.dumps(value, separators=(",", ":")), "application/json")

    def _route(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return None, {}
        return url.path[len(PREFIX):], parse_qs(url.query)

    def do_GET(self):
        path, query = self._route()
        slug, title, old, new = README[PRODUCT]
        route = query.get("rest_route", [""])[0]
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            return self._send(200, f"=== {title} ===\nStable tag: {old if VULN else new}\n", "text/plain")
        if PRODUCT == "wishlist" and path == "/":
            if route == "/wc/v3/wishlist/get_by_user/0":
                return self._json(200, [{"id": 1, "user_id": 0, "share_key": "a1b2c3"}])
            if route == "/wc/v3/wishlist/a1b2c3/get_products":
                delay(query.get("order", [""])[0])
                return self._json(200, [])
        if PRODUCT == "ccb" and path == "/" and PROBE:
            return self._send(200, '<html><head><script type="text/javascript">window.ccb_nonces = '
                                   '{"ccb_payment":"0a1b2c3d4e","ccb_add_order":"5f6a7b8c9d"};</script></head></html>')
        self._send(404, "Not found")

    def do_POST(self):
        path, query = self._route()
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if CATCHALL:
            return self._send(200, "-1")
        if PRODUCT == "ccb" and path == "/wp-admin/admin-ajax.php":
            form = parse_qs(data)
            if form.get("action") == ["create_cc_order"] and form.get("nonce") == ["5f6a7b8c9d"]:
                delay(form.get("data", [""])[0])
                return self._send(200, "0")
            return self._send(403, "-1")
        if PRODUCT == "masterstudy" and path == "/" and PROBE:
            route = query.get("rest_route", [""])[0]
            if route == "/lms/stm-lms/order/items":
                if VULN:
                    return self._send(200, "-1", "application/json")
                return self._json(401, {"code": "rest_forbidden", "data": {"status": 401}})
            return self._json(404, {"code": "rest_no_route", "data": {"status": 404}})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
