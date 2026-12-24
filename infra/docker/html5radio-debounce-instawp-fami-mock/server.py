#!/usr/bin/env python3
# WordPress sites carrying one of the plugins of CVE-2025-31070/31098/31377/31387/31405.
# MOCK_PRODUCT selects the plugin. MOCK_MODE: vuln or patched (first version outside the range).
# MOCK_VARIANT: other = a different plugin under the same path; readme = vulnerable version behind a
# firewall that refuses wp-admin; login = wp-admin redirects every anonymous request to the login page.
# MOCK_PREFIX: sub-directory install.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "radio")
MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

SLUG, TITLE, BAD, GOOD = {
    "radio": ("lbg-cleverbakery", "HTML5 Radio Player - WPBakery Page Builder Addon", "2.5", "2.5.3"),
    "debounce": ("debounce-io-email-validator", "DeBounce Email Validator", "5.7", "5.7.1"),
    "instawp": ("instawp-connect", "InstaWP Connect", "0.1.0.82", "0.1.0.83"),
    "fami": ("fami-woocommerce-compare", "Fami WooCommerce Compare", "1.0.5", "1.0.6"),
    "woofeed": ("woocommerce-to-google-merchant-center", "Woo Product Feed For Marketing Channels", "1.9.0", "1.9.1"),
}[PRODUCT]
VERSION = GOOD if MODE == "patched" else BAD
if VARIANT == "other":
    TITLE = "Some Other Plugin"

README = f"=== {TITLE} ===\nContributors: mock\nStable tag: {VERSION}\n\n== Description ==\nMock.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, content_type, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == f"{PREFIX}/wp-content/plugins/{SLUG}/readme.txt":
            return self.reply(200, "text/plain", README)
        if PRODUCT == "woofeed" and url.path == f"{PREFIX}/wp-admin/admin-post.php":
            return self.admin_post(parse_qs(url.query))
        self.reply(404, "text/plain", "Not found")

    def admin_post(self, query):
        site = f"http://{self.headers.get('Host', 'localhost')}{PREFIX}"
        if VARIANT == "readme":
            return self.reply(403, "text/html", "Forbidden")
        if VARIANT == "login":
            return self.reply(302, "text/html", "", [("Location", f"{site}/wp-login.php?redirect_to={quote(site + self.path)}")])
        wanted = {"page": ["product_woogool"], "woogool_tab": ["woogool_multiple"], "action": ["delete"]}
        if MODE == "vuln" and VARIANT == "" and all(query.get(k) == v for k, v in wanted.items()):
            target = f"{site}/wp-admin/edit.php?post_type=product&page=product_woogool&woogool_tab=woogool_multiple&woogool_sub_tab=feed-lists"
            return self.reply(302, "text/html", "", [("Location", target)])
        self.reply(200, "text/html", "")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
