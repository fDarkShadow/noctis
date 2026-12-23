#!/usr/bin/env python3
"""WordPress pages for the BP Profile Search, Click to Chat, AGE-GATE and Abandoned Cart Pro checks.

WP_PRODUCT picks the plugin. WP_MODE is vuln / patched / other (a site without the plugin) / noprobe
(vulnerable release where the active probe cannot run) / catchall and reflect (hostile look-alikes) /
assets (no readme) / libs (only bundled libraries carry a version).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "bp-profile-search")
MODE = os.environ.get("WP_MODE") or os.environ.get("MOCK_MODE", "patched")
VULN = MODE not in ("patched", "other")
# product: (plugin folder, readme title, vulnerable version, patched version)
PLUGINS = {
    "bp-profile-search": ("bp-profile-search", "BP Profile Search", "5.9", "6.0"),
    "click-to-chat": ("click-to-chat-for-whatsapp", "Click to Chat", "4.44", "4.45"),
    "age-gate": ("wp-site-age-gate", "AGE-GATE", "1.0", "1.0"),
    "abandoned-cart-pro": ("woocommerce-abandon-cart-pro", "Abandoned Cart Pro for WooCommerce", "10.8.0", "10.8.1"),
}
SLUG, TITLE, OLD, FIXED = PLUGINS[PRODUCT]
VERSION = FIXED if MODE == "patched" else OLD
BASE = f"/wp-content/plugins/{SLUG}"
OPML = '{"success":true,"data":{"contents":"<?xml version=\\"1.0\\"?>\\n<opml version=\\"1.0\\"><\\/opml>"}}'
EMPTY = '{"success":true,"data":{"contents":"<p>Sorry, no members were found.</p>"}}'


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
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<html><body>A site about gardening.</body></html>")
        if MODE == "catchall":
            return self._send(200, OPML)
        if MODE == "reflect":
            return self._send(200, f"<html><body class='ht-ctc'>You asked for {unquote(self.path)}</body></html>")
        if url.path == f"{BASE}/readme.txt" and MODE not in ("assets", "libs") and PRODUCT != "age-gate":
            return self._send(200, f"=== {TITLE} ===\nContributors: vendor\nStable tag: {VERSION}\n", "text/plain")
        if PRODUCT == "bp-profile-search" and url.path == "/members/" and MODE != "noprobe":
            return self._send(200, '<script>var BP_Nouveau = {"nonces":{"members":"039c1898ae"}};</script>')
        if PRODUCT == "click-to-chat" and url.path == "/category/uncategorized/" and MODE != "noprobe":
            shown = url.query.split("=", 1)[-1]
            if VULN:
                shown = re.sub(r"\[/?caption\]", "", shown)
            return self._send(200, f"<div class='ht-ctc ht-ctc-greetings'><p>Ask us about {shown}</p></div>")
        if PRODUCT == "age-gate" and url.path == f"{BASE}/admin.php":
            if MODE == "patched":
                return self._send(403, "Forbidden")
            return self._send(200, "<title>Age gate</title><body class='toplevel_page_agegate'>"
                                   "<form method='post'><input type='hidden' name='agegate_save_general_settings'></form>")
        if PRODUCT == "abandoned-cart-pro" and url.path == "/":
            lib = f"<script src='{BASE}/assets/js/select2/select2.min.js?ver=4.0.13'></script>"
            own = "" if MODE == "libs" else f"<link rel='stylesheet' href='{BASE}/assets/css/wcap_style.css?ver={VERSION}'>"
            core = "<script src='/wp-includes/js/jquery/jquery.min.js?ver=3.7.1'></script>"
            return self._send(200, f"<html><head><meta name=\"generator\" content=\"WordPress 6.7.2\">{core}{lib}{own}</head></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        url = urlsplit(self.path)
        if MODE in ("catchall", "reflect", "other"):
            return self.do_GET()
        if PRODUCT == "bp-profile-search" and url.path == "/wp-admin/admin-ajax.php" and MODE != "noprobe":
            cookie = unquote(unquote(self.headers.get("Cookie", "")))
            if "wp-links-opml" not in cookie:
                return self._send(200, EMPTY)
            return self._send(200, OPML) if VULN else self._send(500, "There has been a critical error")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
