#!/usr/bin/env python3
"""WordPress mock for the behavioural plugin tests (Stripe webhook, Relevanssi Light and rtMedia SQL injection).

WPP_PRODUCT  stripe | relevanssi | rtmedia | other (serves another plugin's readme under the same path)
WPP_MODE     vuln | patched
WPP_VERSION  version announced by readme.txt
WPP_PREFIX   optional directory WordPress lives under, e.g. /wordpress
WPP_PROOF    "off": the vulnerable build does not show the behaviour (webhook secret configured, search disabled, REST closed)
WPP_PROOF    "live": only the live-mode webhook secret is empty (the test-mode one is configured)
"""
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WPP_PRODUCT", "other")
VULN = os.environ.get("WPP_MODE", "patched") == "vuln"
VERSION = os.environ.get("WPP_VERSION", "1.0.0")
PREFIX = os.environ.get("WPP_PREFIX", "")
PROOF = os.environ.get("WPP_PROOF", "on") != "off"
LIVE_ONLY = os.environ.get("WPP_PROOF") == "live"

SLUGS = {
    "stripe": ("woo-stripe-payment", "Payment Plugins for Stripe WooCommerce"),
    "relevanssi": ("relevanssi-light", "Relevanssi Light"),
    "rtmedia": ("buddypress-media", "rtMedia for WordPress, BuddyPress and bbPress"),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _readme(self, path):
        for key, (slug, name) in SLUGS.items():
            if path == f"{PREFIX}/wp-content/plugins/{slug}/readme.txt":
                title = name if PRODUCT == key else "Some Other Plugin"
                if PRODUCT not in (key, "other"):
                    return None
                return (f"=== {title} ===\nContributors: noctis\nStable tag: {VERSION}\n\n== Description ==\n\nA plugin.\n\n"
                        f"== Changelog ==\n\n= {VERSION} =\n* Maintenance release.\n\n= 0.9 =\n* Initial release.\n")
        return None

    def do_GET(self):
        url = urlsplit(self.path)
        text = self._readme(url.path)
        if text is not None:
            return self._send(200, text, "text/plain")
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if url.path == PREFIX + "/" and PRODUCT == "relevanssi" and route == "/wp/v2/posts":
            found = VULN and PROOF and query.get("search", [""])[0] == "noctisqzv') OR (1337*3=4011 AND '1'='1"
            return self._send(200, '[{"id":1},{"id":7}]' if found else "[]")
        if PRODUCT == "rtmedia":
            if url.path == PREFIX + "/" and route == "/wp/v2/users":
                return self._send(200, '[{"slug":"alice"},{"slug":"bob"}]')
            if url.path == PREFIX + "/members/alice/media/":
                term = query.get("search", [""])[0]
                if VULN:
                    term = unquote(term)  # the second decoding of the vulnerable build
                items = ""
                if PROOF and VULN and "' AND 1337*3=4011 AND '%'='" in term:
                    items = '<li class="rtmedia-list-item" id="3" data-media_type="photo">Alpha</li>'
                return self._send(200, f'<html><ul class="rtmedia-list">{items}</ul></html>', "text/html")
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if PRODUCT != "stripe" or url.path != PREFIX + "/" or route != "/wc-stripe/v1/webhook":
            return self._send(404, '{"code":"rest_no_route"}')
        test_mode = b'"livemode":false' in body
        secret = b"whsec_configured" if not PROOF or (LIVE_ONLY and test_mode) else b""
        if not VULN and not secret:
            return self._send(401, '{"code":"rest-error","message":"Not authorized.","data":{"status":401}}')
        sig = dict(p.split("=", 1) for p in self.headers.get("Stripe-Signature", "").split(",") if "=" in p)
        good = hmac.new(secret, f"{sig.get('t', '')}.".encode() + body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(good, sig.get("v1", "")):
            return self._send(401, '{"code":"rest-error","message":"Invalid signature received. Verify that your webhook secret is correct.","data":{"status":401}}')
        return self._send(200, "[]")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
