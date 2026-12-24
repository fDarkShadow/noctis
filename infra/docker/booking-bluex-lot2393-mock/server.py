#!/usr/bin/env python3
# WordPress sites carrying TheBooking (CVE-2025-52801) or BlueX for WooCommerce (CVE-2025-68022).
# MOCK_PRODUCT selects the plugin. MOCK_MODE: vuln, or patched (route refused; BlueX 3.4.1, TheBooking has no fix
# so its patched site is a release outside the range with the route refused).
# MOCK_VARIANT: other (another plugin under the same paths), noroute (REST off, readme only),
# plain (only ?rest_route= answers), catchall (every request answers the same page). MOCK_PREFIX: sub-directory.
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "thebooking")
MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

SLUG, TITLE, README, ROUTE, METHOD, BAD, GOOD = {
    "thebooking": ("thebooking", "WordPress Booking Plugin - TheBooking", "README.txt",
                   "/thebooking/v1/delete/service/", "POST", "1.4.4", "1.4.5"),
    "bluex": ("bluex-for-woocommerce", "Plugin BlueX for WooCommerce", "readme.txt",
              "/wc-bluex/v1/get-settings", "GET", "3.4.0", "3.4.1"),
}[PRODUCT]
VERSION = BAD if MODE == "vuln" else GOOD
if VARIANT == "other":
    TITLE = "Some Other Product"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, value):
        self._send(code, json.dumps(value, separators=(",", ":")))

    def _handle(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if VARIANT == "catchall":
            return self._send(200, '<html><body>{"status":"OK"} welcome</body></html>', "text/html")
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        if path == f"/wp-content/plugins/{SLUG}/{README}" and self.command == "GET":
            return self._send(200, f"=== {TITLE} ===\nContributors: x\nStable tag: {VERSION}\n", "text/plain")
        route = parse_qs(url.query).get("rest_route", [None])[0] if path == "/" else None
        if route is None and VARIANT != "plain" and path.startswith("/wp-json"):
            route = path[len("/wp-json"):]
        if route != ROUTE or self.command != METHOD or VARIANT in ("noroute", "other"):
            return self._json(404, {"code": "rest_no_route", "message": "No route was found.", "data": {"status": 404}})
        if MODE != "vuln":
            return self._json(401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.",
                                    "data": {"status": 401}})
        if PRODUCT == "bluex":
            return self._json(200, {"settings": {"districtCode": "SCL"}, "optionsEmissionOs": [],
                                    "account_name": "x", "getBasePath": "https://example.invalid",
                                    "debug": False, "plugin_version": VERSION})
        try:
            uids = json.loads(body).get("uids")
        except (ValueError, AttributeError):
            uids = None
        if uids is None:
            return self._json(400, {"code": "rest_missing_callback_param", "message": "Missing parameter(s): uids"})
        if isinstance(uids, list):
            return self._send(500, "a probe must never send a list of services to remove", "text/plain")
        return self._json(200, {"status": "OK", "services": []})

    do_GET = _handle
    do_POST = _handle


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
