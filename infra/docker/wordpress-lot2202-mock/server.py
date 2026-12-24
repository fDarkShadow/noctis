#!/usr/bin/env python3
# WordPress mock for Sunshine Photo Cart (CVE-2025-31084), Multiple Shipping And Billing Address (31087),
# Material Dashboard (31095) and the HotStar / FLAP themes (31069, 31396).
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote

from mocklib import serve

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "none")
VARIANT = os.environ.get("VARIANT", "")

PLUGINS = {
    "sunshine": ("sunshine-photo-cart", "Sunshine Photo Cart: Free Client Photo Galleries", "3.4.10", "3.4.11"),
    "shipping": ("different-shipping-and-billing-address-for-woocommerce",
                 "Multiple Shipping And Billing Address For Woocommerce", "1.5", "1.6"),
    "amd": ("material-dashboard", "Material Dashboard", "1.4.5", "1.4.6"),
}
THEMES = {"hotstar": ("HotStar", "1.4", "1.5"), "flap": ("FLAP", "1.5", "1.6")}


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

    def _page(self):
        data = "[]"
        cookie = re.search(r"dsabafw_guest_user_data=([^;]+)", self.headers.get("Cookie", ""))
        # Release 1.5 unserializes the cookie entries; 1.6 ignores the cookie.
        if PRODUCT == "shipping" and VULN and VARIANT != "noblock" and cookie:
            rows = json.loads(unquote(cookie.group(1)))
            m = re.fullmatch(r'O:8:"stdClass":1:\{s:6:"noctis";s:(\d+):"([^"]*)";\}', rows[0]["userdata"])
            if m and int(m.group(1)) == len(m.group(2)):
                data = json.dumps({"address1": {"userdata": {"noctis": m.group(2)}, "default": "0"}},
                                  separators=(",", ":"))
        script = ""
        if PRODUCT == "shipping" and VARIANT != "noblock":
            script = ('<script>var DSABAFW_VARS = {"dsabafw_variable":{"dsabafw_billing_user_data":%s}};</script>' % data)
        self._send(200, "<html><body>Shop" + script + "</body></html>")

    def do_GET(self):
        path = self.path.split("?")[0]
        if PRODUCT in PLUGINS:
            slug, title, vuln, fixed = PLUGINS[PRODUCT]
            if path == f"/wp-content/plugins/{slug}/readme.txt":
                return self._send(200, f"=== {title} ===\nRequires at least: 5.5\n"
                                  f"Stable tag: {vuln if VULN else fixed}\n", "text/plain")
        if PRODUCT in THEMES:
            name, vuln, fixed = THEMES[PRODUCT]
            if path == f"/wp-content/themes/{PRODUCT}/style.css":
                return self._send(200, f"/*\nTheme Name: {name}\nAuthor: themeton\n"
                                  f"Version: {vuln if VULN else fixed}\n*/\n", "text/css")
        if path == "/":
            return self._page()
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        path, _, query = self.path.partition("?")
        # Sunshine <= 3.4.10 with Stripe enabled: an object body dies on the array access, any other body
        # reaches the signature check (500 without the Stripe SDK, 400 with it).
        if (PRODUCT == "sunshine" and VULN and VARIANT != "nostripe" and path == "/"
                and "sunshine_stripe_webhook" in parse_qs(query)):
            if body.startswith("O:") or VARIANT != "sdk":
                return self._send(500, "<title>WordPress &rsaquo; Error</title>")
            return self._send(400, "")
        if PRODUCT == "amd" and path == "/wp-admin/admin-ajax.php":
            form = {k: v[0] for k, v in parse_qs(body).items()}
            email = form.get("reset_password[email]")
            if form.get("action") == "public_amd_ajax_handler" and email is not None:
                if email != "admin@example.com":
                    msg = "Email not found"
                elif VULN and len(form.get("reset_password[new_password]", "")) < 8:
                    msg = "Password must contain at least 8 characters"
                else:
                    msg = "Entered verification code is not correct or has been expired"
                return self._send(200, json.dumps({"success": False, "data": {"msg": msg}},
                                                  separators=(",", ":")), "application/json")
            return self._send(400, "0")
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
