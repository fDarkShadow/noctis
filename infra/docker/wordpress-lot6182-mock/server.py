#!/usr/bin/env python3
# Mock of five WordPress plugins (lot 6182): their readme files and the registration form of Stop Registration Spam.
# MOCK_MODE: vuln | patched. MOCK_PRODUCT selects one plugin, MOCK_VARIANT a special case, MOCK_PREFIX a subfolder.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

# slug: (readme of the affected release, readme of a later release)
PRODUCTS = {
    "license-envato": ("=== License For Envato ===\nStable tag: 1.0.0\n", "=== License For Envato ===\nStable tag: 1.1.0\n"),
    "chillpay-payment-gateway": ("=== ChillPay WooCommerce ===\nStable tag: 2.5.3\n", "=== ChillPay WooCommerce ===\nStable tag: 2.6.0\n"),
    "coming-soon-countdown": ("=== Coming Soon Countdown ===\nStable tag: 2.2\n", "=== Coming Soon Countdown ===\nStable tag: 2.3\n"),
    "debounce-io-email-validator": ("=== DeBounce Email Validator ===\nStable tag: 5.7.1\n", "=== DeBounce Email Validator ===\nStable tag: 5.8.2\n"),
    "stop-registration-spam": ("=== Stop Registration Spam ===\nStable tag: 1.24\n", "=== Stop Registration Spam ===\nStable tag: 1.25\n"),
}
MODE = os.environ.get("MOCK_MODE", "patched")
SLUG = os.environ.get("MOCK_PRODUCT", "stop-registration-spam")
VARIANT = os.environ.get("MOCK_VARIANT", "")
AFFECTED, LATER = PRODUCTS[SLUG]
PREFIX = os.environ.get("MOCK_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", location=None):
        data = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self, value):
        # "closed": registration disabled, WordPress redirects away from the form
        if VARIANT in ("closed", "closed_noheader"):
            return self._send(302, "", location=f"{PREFIX}/wp-login.php?registration=disabled")
        if VARIANT == "other":
            field = ""
        else:
            field = f'<input type="text" name="tomcustomq" id="tomcustomq" class="input" value="{value}" size="10" />'
        page = f'<html><body><form name="registerform" id="registerform" method="post">{field}</form></body></html>'
        return self._send(200, page, "text/html; charset=UTF-8")

    def _is_form(self, url):
        return (SLUG == "stop-registration-spam" and url.path == f"{PREFIX}/wp-login.php"
                and parse_qs(url.query).get("action") == ["register"])

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._send(200, f"<html><body>Welcome {unquote(self.path)}</body></html>", "text/html")
        if self._is_form(url):
            return self._form("")
        if url.path != f"{PREFIX}/wp-content/plugins/{SLUG}/readme.txt" or VARIANT == "noreadme":
            return self._send(404, "Not found")
        if VARIANT == "other":
            return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n")
        if VARIANT == "closed_noheader":
            return self._send(200, "Stop Registration Spam\nStable tag: 1.22\n" if MODE == "vuln" else LATER)
        return self._send(200, AFFECTED if MODE == "vuln" else LATER)

    def do_POST(self):
        url = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if VARIANT == "catchall":
            return self._send(200, f"<html><body>You sent {raw} {unquote(raw)}</body></html>", "text/html")
        if not self._is_form(url):
            return self._send(404, "Not found")
        value = parse_qs(raw).get("tomcustomq", [""])[0]
        # WordPress adds slashes to request values; a fixed release would escape the value
        value = value.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")
        return self._form(value if MODE == "vuln" and VARIANT != "handpatched" else html.escape(value))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
