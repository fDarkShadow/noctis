#!/usr/bin/env python3
"""WordPress mock for CVE-2025-3472 (Ocean Extra), CVE-2025-3775 (ShopLentor), CVE-2025-3780 (WCFM).

LOT_MODE=vuln|patched, LOT_PRODUCT=ocean|woolentor|wcfm. Replies reproduce the real plugins.
LOT_VARIANT:
  lowstock (ocean) the product has 10 units: larger quantities are refused
  norule   (ocean) the free shipping minimum is never reached, the shortcode is only echoed back
  blocked  (woolentor) the site blocks outgoing HTTP
  refuseall (woolentor) every URL is refused as an invalid domain
  catchall (wcfm) every admin-post page answers the wizard
LOT_PREFIX: directory the site lives under.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
VARIANT = os.environ.get("LOT_VARIANT", "")
PREFIX = os.environ.get("LOT_PREFIX", "")

WIZARD = (
    "<!DOCTYPE html><html><head><title>WCFM &rsaquo; Setup Wizard</title>"
    "<link rel='stylesheet' href='/wp-content/plugins/wc-frontend-manager/assets/css/setup/"
    "wcfm-style-dashboard-setup.css?ver=6.7.16'></head><body><ol class=\"wc-setup-steps\">"
    "<li>Dashboard Setup</li></ol></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, value, code=200):
        self._send(code, json.dumps(value, separators=(",", ":")).replace("/", "\\/"), "application/json")

    def _route(self, form):
        parts = urlsplit(self.path)
        if not parts.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = parts.path[len(PREFIX):]
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        action = form.get("action") or query.get("action", "")
        if PRODUCT == "ocean":
            return self._ocean(path, query, form, action)
        if PRODUCT == "woolentor":
            return self._woolentor(path, query, action)
        if PRODUCT == "wcfm":
            return self._wcfm(path, query)
        self._send(404, "Not found")

    def _ocean(self, path, query, form, action):
        if path == "/wp-content/plugins/ocean-extra/readme.txt":
            version = "2.4.6" if VULN else "2.4.7"
            return self._send(200, f"=== Ocean Extra ===\nContributors: oceanwp\nStable tag: {version}\n\n"
                                   f"== Changelog ==\n\n= {version} =\n* Release.\n", "text/plain")
        if query.get("rest_route") == "/wc/store/v1/products":
            return self._json([{"id": 14, "name": "Widget", "type": "simple", "is_purchasable": True,
                                "is_in_stock": True}])
        if path == "/" and query.get("add-to-cart") == "14":
            if VARIANT == "lowstock" and int(query.get("quantity", "1")) > 10:
                return self._send(200, "<html>not enough stock</html>")
            return self._send(200, "<html>cart</html>", headers=[
                ("Set-Cookie", "woocommerce_items_in_cart=1; path=/"),
                ("Set-Cookie", "woocommerce_cart_hash=e05df0baaf8f2a66; path=/"),
                ("Set-Cookie", "wp_woocommerce_session_fd85c9d5=t_5f78%7C%7C1798687301; path=/; HttpOnly")])
        if path == "/wp-admin/admin-ajax.php" and action == "update_oceanwp_woo_free_shipping_left_shortcode":
            content = form.get("content_rech_data", "")
            cookie = self.headers.get("Cookie", "")
            full = "wp_woocommerce_session_" in cookie and "woocommerce_items_in_cart=1" in cookie
            if not full or VARIANT == "norule":
                return self._json("<span class='oceanwp-woo-free-shipping' data-content='x' data-reach='"
                                  + content.replace('"', "&quot;") + "'>x</span>")
            pattern = r"\[caption[^\]]*\](.*?)\[/caption\]"
            content = re.sub(pattern, r"\1" if VULN else "", content)
            return self._json('<span class="oceanwp-woo-free-shipping">' + content + "</span>")
        self._send(404, "Not found")

    def _woolentor(self, path, query, action):
        if path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if action != "woolentor_proxy_image" or not VULN:
            return self._send(400, "0")
        url = query.get("url", "")
        if "library.shoplentor.com" not in url or VARIANT == "refuseall":
            return self._json({"success": False, "data": "Invalid domain"})
        if VARIANT == "blocked":
            return self._json({"success": False, "data": "User has blocked requests through HTTP."})
        host = urlsplit(url).hostname or ""
        self._json({"success": False, "data": f"cURL error 6: Could not resolve host: {host}"})

    def _wcfm(self, path, query):
        if path != "/wp-admin/admin-post.php":
            return self._send(404, "Not found")
        if VARIANT == "catchall":
            return self._send(200, WIZARD)
        if not VULN:  # 6.7.17 refuses every anonymous admin request
            return self._send(500, "<title>Access Denied</title>You don't have permission to access this page.")
        self._send(200, WIZARD if query.get("page") == "wcfm-setup" else "")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        self._route({k: v[0] for k, v in parse_qs(raw).items()})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
