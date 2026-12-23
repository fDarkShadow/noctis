#!/usr/bin/env python3
"""Mock of the WordPress endpoints used by the lot 466 SQL injection tests.

WP466_MODE: vuln | patched. WP466_BLIND=1 keeps the version pages only (active requests are refused).
WP466_NOREADME=1 hides the readme files.
WP466_CATCHALL=1 answers every request with the same page.
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("WP466_MODE", "patched") == "vuln"
BLIND = os.environ.get("WP466_BLIND") == "1"
NOREADME = os.environ.get("WP466_NOREADME") == "1"
CATCHALL = os.environ.get("WP466_CATCHALL") == "1"
SESSION = "wp_woocommerce_session_0123456789abcdef0123456789abcdef"

READMES = {
    "wc-multivendor-marketplace": ("WCFM Marketplace - Multivendor Marketplace for WooCommerce", "3.8.1", "3.8.2"),
    "wp-multi-store-locator-pro": ("WP Multi Store Locator Pro", "4.5.1", "4.5.2"),
    "geodir_location_manager": ("GeoDirectory Location Manager", "2.3.38", "2.3.39"),
}


def pause(sql):
    """Run SLEEP(n) found in a value the vulnerable build puts into SQL."""
    found = re.search(r"SLEEP\((\d+)\)", sql)
    if VULN and found:
        time.sleep(min(int(found.group(1)), 5))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if CATCHALL:
            return self._send(200, "<html><body>Welcome</body></html>")
        found = re.fullmatch(r"/wp-content/plugins/([a-z0-9_-]+)/readme\.txt", url.path)
        if found and found.group(1) in READMES and not NOREADME:
            name, old, new = READMES[found.group(1)]
            return self._send(200, f"=== {name} ===\nStable tag: {old if VULN else new}\n", "text/plain")
        route = query.get("rest_route", "")
        if route == "/wc/store/v1/products" and not BLIND:
            return self._send(200, json.dumps([{"id": 12, "name": "Thing", "type": "simple"}], separators=(",", ":")), "application/json")
        if route == "/geodir/v2/locations/cities" and not BLIND:
            if query.get("orderby") == "lat_lon":
                pause(query.get("latitude", ""))
            return self._send(200, json.dumps([{"id": 1, "city": "Paris"}]), "application/json")
        if query.get("pagename") == "checkout" and SESSION in self.headers.get("Cookie", ""):
            return self._send(200, '<script>var wc_checkout_params = {"update_order_review_nonce":"a1b2c3d4e5"};</script>')
        if url.path == "/" and not route and not url.query:
            version = "2.3.38" if VULN else "2.3.39"
            return self._send(200, "<html><link href=\"/wp-content/plugins/geodir_location_manager/assets/css/"
                              f"geodir-location.css?ver={version}\"><script src=\"/wp-content/plugins/"
                              "wp-multi-store-locator-pro/assets/js/frontend_script.js\"></script></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        form = self._form()
        if CATCHALL:
            return self._send(200, "<html><body>Welcome</body></html>")
        if BLIND:
            return self._send(403, "Forbidden")
        if url.query == "wc-ajax=add_to_cart" and form.get("product_id") == "12":
            return self._send(200, "{}", "application/json", [
                ("Set-Cookie", "woocommerce_items_in_cart=1; path=/"),
                ("Set-Cookie", "woocommerce_cart_hash=abc; path=/"),
                ("Set-Cookie", f"{SESSION}=t_abc; path=/; HttpOnly"),
            ])
        if url.query == "wc-ajax=update_order_review" and form.get("security") == "a1b2c3d4e5":
            data = parse_qs(form.get("post_data", ""))
            pause(unquote(data.get("wcfmmp_user_location_lng", [""])[0]))
            return self._send(200, '{"result":"success","fragments":{}}', "application/json")
        if url.path == "/wp-admin/admin-ajax.php" and form.get("action") == "make_search_request":
            radius = form.get("store_locatore_search_radius", "")
            stores = [{"lat": "40.7", "lng": "-74.0", "infowindow": "<div class=\"store-infowindow\">Shop</div>"}]
            # The patched build casts the radius to a number: no pause, stores listed.
            if VULN and radius.endswith("=0"):
                pause(radius)
                stores = []
            body = json.dumps({"center": {"lat": "40", "lng": "-74"}, "locations": stores}, separators=(",", ":"))
            return self._send(200, f"<script>var locations = {body};\nstore_locator_map_initialize(locations);</script>")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
