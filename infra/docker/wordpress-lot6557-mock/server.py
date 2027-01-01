#!/usr/bin/env python3
"""WordPress pages for CVE-2025-64633, 64634, 64635, 64636 and 64638.

PRODUCT: norebro, avada, youtube, thermometer, onpay or other. VERSION: release announced (defaults to the last affected
one in the vuln image, to the fixed one in the patched image). PREFIX: WordPress sub-directory.
README: "off" hides readme.txt. ASSETS (norebro): "own" or "libs" on the home page; ASSETS_VERSION: release its own asset announces (defaults to VERSION).
AJAX (youtube): open (feed location action answers) or off (admin-ajax answers 400 "0", as 2.6.1 does).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6557_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")
PREFIX = os.environ.get("PREFIX", "")
README = os.environ.get("README", "on")
ASSETS = os.environ.get("ASSETS", "own")

# product: (readme path or None, readme title, last affected, fixed)
PRODUCTS = {
    "norebro": ("/wp-content/plugins/norebro-extra/readme.txt", "Norebro Extra", "1.6.8", "1.6.9"),
    "avada": (None, "Avada", "7.13.2", "7.13.3"),
    "youtube": ("/wp-content/plugins/feeds-for-youtube/README.txt", "Feeds for YouTube (YouTube video, channel, and gallery plugin)", "2.4.0", "2.6.1"),
    "thermometer": ("/wp-content/plugins/donation-thermometer/readme.txt", "Donation Thermometer", "2.2.7", "2.2.8"),
    "onpay": ("/wp-content/plugins/onpay-io-for-woocommerce/README.txt", "OnPay.io for WooCommerce", "1.0.47", "1.0.48"),
}
_, _, LAST, FIXED = PRODUCTS.get(PRODUCT, (None, "", "1.0.0", "1.0.1"))
VERSION = os.environ.get("VERSION") or (LAST if VULN else FIXED)
AJAX = os.environ.get("AJAX") or ("open" if VULN else "off")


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

    def _path(self):
        path = urlsplit(self.path).path
        return path[len(PREFIX):] if path.startswith(PREFIX + "/") else None

    def do_GET(self):
        path = self._path()
        readme, title, _, _ = PRODUCTS.get(PRODUCT, (None, "", "", ""))
        if path == readme and readme and README == "on":
            return self._send(200, f"=== {title} ===\nContributors: lab\nStable tag: {VERSION}\n\nDescription.\n", "text/plain")
        if PRODUCT == "avada" and path == "/wp-content/themes/Avada/style.css":
            return self._send(200, f"/*\nTheme Name: Avada\nVersion: {VERSION}\n*/\n", "text/css")
        if PRODUCT == "norebro" and path == "/":
            asset = f"js/norebro-extra.js?ver={os.environ.get('ASSETS_VERSION') or VERSION}" if ASSETS == "own" else "assets/swiper/swiper.min.js?ver=1.4.0"
            return self._send(200, f"<html><script src=\"{PREFIX}/wp-content/plugins/norebro-extra/{asset}\"></script></html>")
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if self._path() != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        form = parse_qs(body)
        if PRODUCT == "youtube" and form.get("action") == ["sby_do_locator"] and AJAX == "open" and "feed_id" not in form:
            return self._send(200, "invalid feed ID")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
