#!/usr/bin/env python3
"""WordPress plugin mock for CVE-2025 lot 2212 (Quentn WP, Fable Extra, Eventin, WPFunnels, CoinPayments).

LOT2212_MODE:
  vuln / patched        the affected / fixed releases
  configured            affected releases, Quentn connected to an API key (empty-key signatures refused)
  windows               affected Fable Extra on Windows
  no-shop               affected Fable Extra without its wishlist (version only)
  blocked               affected releases with the REST routes filtered
  accepts-all           fixed Quentn readme, a server answering the role list whatever the signature
  passwd-everywhere     fixed releases, every AJAX reply contains /etc/passwd
  conflict-everywhere   fixed releases, every POST answers 409 empty_file
"""
import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT2212_MODE", "patched")
VULN = MODE in ("vuln", "configured", "windows", "no-shop", "blocked")
API_KEY = "s3cr3t-api-key" if MODE == "configured" else ""
SESSION = "noctislot2212"

PLUGINS = {
    "quentn-wp": ("Quentn WP", "1.2.8", "1.2.9"),
    "fable-extra": ("Fable Extra", "1.0.6", "1.0.7"),
    "wp-event-solution": ("Event Manager, Events Calendar, Tickets, Registrations - Eventin", "4.0.26", "4.0.27"),
    "wpfunnels": ("Easiest Funnel Builder For WordPress & WooCommerce - WPFunnels", "3.5.18", "3.5.19"),
    "coinpayments-payment-gateway-for-woocommerce": ("CoinPayments.net Payment Gateway for WooCommerce", "1.0.17", "1.0.18"),
}

ROLES = json.dumps(json.dumps({"administrator": "Administrator", "editor": "Editor"}, separators=(",", ":")))
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, value):
        self._send(code, json.dumps(value, separators=(",", ":")), "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        parts = url.path.split("/")
        if len(parts) == 5 and parts[1:3] == ["wp-content", "plugins"] and parts[4] == "readme.txt" and parts[3] in PLUGINS:
            title, affected, fixed = PLUGINS[parts[3]]
            version = affected if VULN else fixed
            self._send(200, f"=== {title} ===\nRequires at least: 5.0\nStable tag:  {version}\n\n== Description ==\n", "text/plain")
        elif url.path == "/" and query.get("post_type") == ["product"] and MODE != "no-shop":
            if query.get("p") == ["16"]:
                self._send(200, '<div class="fable-extra-wcwl-add-to-wishlist fable-extra-woowishlist-button '
                                'fable-extra-woowishlist-button-single" data-id="16" data-nonce="4d91ed64f3"></div>')
            else:
                self._send(200, '<a href="?add-to-cart=16" class="button add_to_cart_button" data-product_id="16">Add to cart</a>')
        else:
            self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query["rest_route"][0] if "rest_route" in query else url.path.removeprefix("/wp-json")
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "conflict-everywhere":
            self._json(409, {"code": "empty_file", "message": "You must provide a valid file."})
        elif url.path == "/wp-admin/admin-ajax.php":
            self._ajax(parse_qs(raw))
        elif route == "/quentn/api/v1/get-user-roles" and MODE != "blocked":
            self._roles(raw)
        elif route == "/eventin/v2/speakers/import" and MODE != "blocked":
            if VULN:
                self._json(409, {"code": "empty_file", "message": "You must provide a valid file.", "data": {"status": 409}})
            else:
                self._json(401, {"code": "rest_forbidden", "data": {"status": 401}})
        else:
            self._json(404, {"code": "rest_no_route", "data": {"status": 404}})

    def _roles(self, raw):
        if MODE == "accepts-all":
            self._send(200, ROLES, "application/json")
            return
        if not VULN:
            self._json(401, {"code": "api_key_not_set", "message": "API key is not configured"})
            return
        try:
            body = json.loads(raw)
            expected = hashlib.sha256(f"{body['data']}{body['vu']}{API_KEY}".encode()).hexdigest()
            signed = body["hash"] == expected
        except (ValueError, KeyError, TypeError):
            signed = False
        if signed:
            self._send(200, ROLES, "application/json")
        else:
            self._json(401, {"code": "invalid_key", "message": "Incorrect Api Key"})

    def _ajax(self, form):
        action = form.get("action", [""])[0]
        if MODE == "passwd-everywhere":
            self._send(200, PASSWD + WIN_INI, "text/plain", [("Set-Cookie", "PHPSESSID=" + SESSION + "; path=/")])
        elif MODE == "no-shop":
            self._send(400, "0")
        elif action == "fable_extra_woowishlist_add" and form.get("pid") == ["16"] and form.get("nonce") == ["4d91ed64f3"]:
            self._send(200, '{"success":true}', "application/json", [("Set-Cookie", "PHPSESSID=" + SESSION + "; path=/")])
        elif action == "fable_extra_woowishlist_update" and form.get("isWishlistPage") == ["true"]:
            if "PHPSESSID=" + SESSION not in self.headers.get("Cookie", ""):
                self._json(200, {"success": True, "data": {"wishList": '<p class="empty">No products added to wishlist.</p>'}})
                return
            try:
                template = json.loads(form["wishListData"][0])["template"]
            except (ValueError, KeyError, TypeError):
                template = ""
            content = "<div>product</div>"
            if VULN and template.startswith("../" * 8):
                target = template.replace("../", "")
                if MODE == "windows":
                    content = WIN_INI if target == "Windows/win.ini" else content
                elif target == "etc/passwd":
                    content = PASSWD
            self._json(200, {"success": True, "data": {"wishList": '<div class="wf-row">' + content + "</div>"}})
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
