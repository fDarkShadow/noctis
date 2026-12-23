#!/usr/bin/env python3
"""WordPress mock for Listdom, Conekta, Knit Pay, Insightly and Keap/Infusionsoft."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote

from mocklib import serve

VULN = os.environ.get("LOT347_MODE", "patched") == "vuln"
OTHER = os.environ.get("LOT347_OTHER") == "1"
CATCHALL = os.environ.get("LOT347_CATCHALL") == "1"
NOPAGES = os.environ.get("LOT347_NOPAGES") == "1"
LOCKOUT = int(os.environ.get("LOT347_LOCKOUT", "0"))  # login attempts allowed
NOREADME = os.environ.get("LOT347_NOREADME") == "1"
ATTEMPTS = []

# slug: (readme title, vulnerable release, fixed release)
PLUGINS = {
    "listdom": ("Listdom: AI-powered Business Directory with Classifieds Ads Listings", "5.5.0", "5.6.0"),
    "conekta-payment-gateway": ("Conekta Payment Gateway", "6.0.0", "6.0.1"),
    "knit-pay": ("Knit Pay - Cashfree, Instamojo, Razorpay, PayPal and more", "9.4.0.0", "9.4.0.1"),
    "cf7-insightly": ("WP Insightly for Contact Form 7, WPForms, Elementor, Formidable and Ninja Forms", "1.1.4", "1.1.5"),
    "cf7-infusionsoft": ("Integration for Keap/infusionsoft and Contact Form 7, WPForms, Elementor, Formidable, Ninja Forms", "1.2.1", "1.2.2"),
}


def cart_page():
    cards = {"name": "conekta", "api_key": "key_PUBLICmock00000000"}
    bank = {"name": "conekta_bank_transfer"}
    if VULN:
        bank["api_key"] = "key_PRIVATEmock00000000"
    data = json.dumps({"paymentMethodData": {"conekta": cards, "conekta_bank_transfer": bank}}, separators=(",", ":"))
    return ("<html><body><script>var wcSettings = wcSettings || JSON.parse( decodeURIComponent( '"
            + quote(data, safe="") + "' ) );</script></body></html>")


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

    def do_GET(self):
        path = self.path.split("?")[0]
        if CATCHALL:
            return self._send(200, "<html><body>Welcome</body></html>")
        if OTHER:
            if path.endswith("/readme.txt"):
                return self._send(200, "=== Some Other Plugin ===\nStable tag: 1.0.0\n", "text/plain")
            return self._send(404, "Not found")
        for slug, (title, old, new) in PLUGINS.items():
            if not NOREADME and path == f"/wp-content/plugins/{slug}/readme.txt":
                return self._send(200, f"=== {title} ===\r\nStable tag: {old if VULN else new}\r\n", "text/plain")
        if not NOPAGES and path == "/login/":
            return self._send(200, '<form><input type="hidden" id="lsd_login" name="lsd_login" value="0a1b2c3d4e" /></form>')
        if not NOPAGES and path == "/cart/":
            return self._send(200, cart_page())
        return self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        get = lambda k: form.get(k, [""])[0]
        if CATCHALL:
            return self._send(200, "<html><body>Welcome</body></html>")
        if OTHER or NOPAGES or self.path != "/wp-admin/admin-ajax.php" or get("action") != "lsd_login":
            return self._send(400, "0")
        if get("lsd_login") != "0a1b2c3d4e":
            return self._reply("Security nonce is missing or invalid!")
        ATTEMPTS.append(1)
        if LOCKOUT and len(ATTEMPTS) > LOCKOUT:
            return self._reply("Too many failed login attempts.")
        # 5.6.0 drops a role that carries no signature
        if VULN and get("lsd_role") == "subscriber":
            return self._reply("User not found!")
        return self._reply(f"<strong>Error:</strong> The username <strong>{get('log')}</strong> is not registered on this site.")

    def _reply(self, message):
        self._send(200, json.dumps({"success": 0, "message": message}, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
