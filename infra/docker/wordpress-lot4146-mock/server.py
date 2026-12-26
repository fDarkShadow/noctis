#!/usr/bin/env python3
"""WordPress plugin mock for CVE-2024-52440 / 52441 / 52443 / 52475.

MOCK_PRODUCT: xpresslane | quicklearn | geolocator | wawp
MOCK_MODE: vuln | filtered (flaw not reachable, old readme) | fixed (release out of range, safe code)
           | backport (Wawp: old readme, safe code)
           | catchall (same page for every request) | other (another product)
"""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "xpresslane")
MODE = os.environ.get("MOCK_MODE", "fixed")
PREFIX = os.environ.get("WP_PREFIX", "")

# slug, readme file, title, vulnerable version, fixed version
PLUGINS = {
    "xpresslane": ("xpresslane-integration-for-woocommerce", "README.txt", "Xpresslane Fast Checkout", "1.0.0", "1.0.1"),
    "quicklearn": ("quick-learn", "readme.txt", "Quick Learn", "1.0.1", "2.1"),
    "geolocator": ("geolocator", "readme.txt", "Geolocator", "1.1", "1.2"),
    "wawp": ("automation-web-platform", "readme.txt",
             "Wawp OTP Verification, Order Notifications, and Country Code Selector for WooCommerce", "3.0.17", "3.0.18"),
}
SLUG, README, TITLE, OLD, NEW = PLUGINS[PRODUCT]


def notice(text):
    return json.dumps({"success": False, "data": {"message": '<li class="awp-notice danger">' + text + "</li>"}}, separators=(",", ":"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _path(self):
        u = urlsplit(self.path)
        if not u.path.startswith(PREFIX + "/"):
            return None, {}
        return u.path[len(PREFIX):], parse_qs(u.query)

    def _cookie(self, name):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return unquote(v)
        return None

    def _critical(self):
        self._send(500, "<p>There has been a critical error on this website.</p>")

    def do_GET(self):
        path, query = self._path()
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        if MODE == "other":
            if path == "/wp-content/plugins/%s/%s" % (SLUG, README):
                return self._send(200, "=== Another Plugin ===\nStable tag: 0.1\n", "text/plain")
            return self._send(404, "Not found")
        if path == "/wp-content/plugins/%s/%s" % (SLUG, README):
            version = NEW if MODE == "fixed" else OLD
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, version), "text/plain")
        if path != "/":
            return self._send(404, "Not found")
        if MODE == "vuln":
            if PRODUCT == "quicklearn" and "act" in query:
                raw = base64.b64decode(query["act"][0])
                if raw.startswith(b"O:"):
                    return self._critical()
            if PRODUCT == "geolocator" and (self._cookie("geolocator_location") or "").startswith("O:"):
                return self._critical()
        body = "<html><body>Blog"
        if PRODUCT == "wawp" and MODE != "filtered":
            body += '<script>var wwo = {"otp_nonce":"1111111111","login_nonce":"0123abcdef"};</script>'
        return self._send(200, body + "</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        path, _ = self._path()
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        if MODE in ("other", "filtered") or path != "/wp-admin/admin-ajax.php":
            return self._send(403 if MODE == "filtered" else 404, "Forbidden")
        action = form.get("action", [""])[0]
        if PRODUCT == "xpresslane" and action == "set_form" and MODE == "vuln" and "wpnonce" in form:
            raw = base64.b64decode(form.get("mwb_cart_data", [""])[0]).decode("latin-1")
            fields = raw.split('"')
            cart = {fields[1]: fields[3], "total": 0} if len(fields) > 3 else {}
            return self._send(200, json.dumps({"status": 200, "cart_data": json.dumps(cart), "encrypt_payload": None}))
        if PRODUCT == "wawp" and action == "awp_login" and form.get("nonce") == ["0123abcdef"]:
            if MODE in ("fixed", "backport"):
                return self._send(200, notice("OTP has expired or is invalid. Please request a new one."))
            if self._cookie("wc_log_awp") is None:
                return self._send(200, notice("Required fields are missing."))
            return self._send(200, notice("Mismatch passkey. Try again."))
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
