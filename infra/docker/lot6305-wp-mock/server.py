#!/usr/bin/env python3
"""WordPress mock for the lot 6305 missing authorization and content injection tests.

MOCK_CASE picks the plugin (visual-header, profiler, get-cash, wishlist, easy-appointments).
MOCK_MODE: vuln, vuln_old (Get Cash 3.2.2 answer), too_old (release older than the affected code), patched, inactive (vulnerable readme, hooks not registered) or catchall
(another product that answers every probe the way a vulnerable site would).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

CASE = os.environ.get("MOCK_CASE", "")
MODE = os.environ.get("MOCK_MODE", "patched")

# case -> (slug, readme file, vulnerable readme, fixed readme or None when there is no fixed release)
PLUGINS = {
    "visual-header": ("visual-header", "readme.txt",
                      "\ufeff=== Visual Header ===\nContributors: dastan-web\nvar: 1.3\n",
                      "\ufeff=== Visual Header ===\nContributors: dastan-web\nvar: 1.5.2\nStable tag: 1.5\n"),
    "profiler": ("profiler-what-slowing-down", "README.txt",
                 "=== Plugin Name ===\nStable tag: 1.0.0\n\nWith this Plugin Performance Profiler you will be able\n",
                 None),
    "get-cash": ("get-cash", "readme.txt",
                 "=== Get Cash ===\nStable tag: 3.2.3\n", "=== Get Cash ===\nStable tag: 4.0\n"),
    "wishlist": ("wish-list-for-woocommerce", "readme.txt",
                 "=== Wishlist for WooCommerce: Multi Wishlists Per Customer  ===\nStable tag: 3.2.3\n",
                 "=== Wishlist for WooCommerce: Multi Wishlists Per Customer  ===\nStable tag: 3.2.4\n"),
    "easy-appointments": ("easy-appointments", "readme.txt",
                          "=== Easy Appointments ===\nStable tag: 3.12.14\n",
                          "=== Easy Appointments ===\nStable tag: 3.12.14.1\n"),
}

TOO_OLD = {
    "get-cash": "=== Get Cash ===\nStable tag: 1.0\n",
    "wishlist": "=== Wishlist for WooCommerce ===\nStable tag: 3.0.7\n",
    "easy-appointments": "=== Easy Appointments ===\nStable tag: 3.12.9.1\n",
}

MARKUP = "text/html; charset=UTF-8"
JSON = "application/json; charset=UTF-8"
HOME = "<!DOCTYPE html>\n<html><head><title>Site</title></head><body>Home</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct=MARKUP, headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        slug, readme, old, fixed = PLUGINS[CASE]
        live = MODE in ("vuln", "vuln_old", "catchall")

        if url.path == f"/wp-content/plugins/{slug}/{readme}":
            if MODE == "catchall":
                return self._send(200, "=== Other Plugin ===\nStable tag: 1.0\n", "text/plain")
            text = fixed if MODE == "patched" else old
            if MODE == "vuln_old":
                text = "=== Get Cash ===\nStable tag: 3.2.2\n"
            if MODE == "too_old":
                text = TOO_OLD[CASE]
            if text is None:
                return self._send(404, "Not found")
            return self._send(200, text, "text/plain")

        if url.path == "/wp-admin/admin-ajax.php":
            action = (query.get("action") or parse_qs(body).get("action") or [""])[0]
            if CASE == "visual-header" and action == "vh_library" and live:
                return self._send(200, "")
            if CASE == "wishlist" and action == "alg_wc_wl_clear_wish_list_admin":
                # user_id above 0 would delete data on the real plugin: the test must never send it.
                if query.get("user_id") != ["0"]:
                    return self._send(500, "unexpected user_id")
                if live:
                    back = self.headers.get("Referer", "/") + "?cleared=1"
                    return self._send(302, "", headers={"Location": back})
                if MODE == "patched":
                    return self._send(200, "")
            return self._send(400, "0")

        route = (query.get("rest_route") or [""])[0]
        if route:
            if CASE == "get-cash" and route == "/get-cash/v1/form" and self.command == "POST" and live:
                if body:
                    return self._send(500, "unexpected body")
                message = "Error: Invalid/Missing field(s): receiver, sender, payment_method, currency, amount"
                if MODE == "vuln_old":
                    message = "Recording transaction Failed"
                return self._send(200, json.dumps({"status": "error", "message": message}, separators=(",", ":")).replace("/", "\\/"), JSON)
            if CASE == "easy-appointments" and route == "/wp/v2/eablocks/render_shortcode" and self.command == "POST":
                if live:
                    shortcode = json.loads(body)["shortcode"]
                    return self._send(200, json.dumps(shortcode).replace("/", "\\/"), JSON)
                if MODE == "patched":
                    return self._send(401, '{"code":"rest_forbidden","data":{"status":401}}', JSON)
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}', JSON)

        if CASE == "profiler" and "wpsd" in query and live:
            if "plugin" in query:
                return self._send(500, "unexpected plugin parameter")
            if query["wpsd"] == ["1"]:
                return self._send(200, "closing request")
        return self._send(200, HOME)

    do_GET = _handle
    do_POST = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
