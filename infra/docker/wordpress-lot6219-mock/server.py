#!/usr/bin/env python3
"""WordPress mock of lot 6219: plugin readmes (bbPress Move Topics, bbPress Notify, Simple Stripe Checkout,
LearnPress Export Import) and a site running the Newspaper theme with tagDiv Composer.

MOCK_PRODUCT picks the product, MOCK_MODE is vuln | patched | other, MOCK_PREFIX installs WordPress in a subdirectory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
PRODUCT = os.environ.get("MOCK_PRODUCT", "bbpmove")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# product: (slug, readme title, last affected release, first fixed release)
READMES = {
    "bbpmove": ("bbp-move-topics", "=== bbPress Move Topics ===", "1.1.6", "1.1.7"),
    "bbpnotify": ("bbpress-notify-nospam", "=== bbPress Notify (No-Spam) ===", "2.19.5", "2.20"),
    "stripe": ("simple-stripe-checkout", "=== Simple Stripe Checkout ===", "1.1.28", "1.1.29"),
    "learnpress": ("learnpress-import-export", "===  LearnPress Export Import - WordPress extension for LearnPress ===", "4.0.9", "4.1.0"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if PRODUCT == "tagdiv":
            self._tagdiv(path)
            return
        slug, title, last, fixed = READMES[PRODUCT]
        if MODE == "other":
            self._send(200, "=== Some Other Plugin ===\nStable tag: 0.1\n")
        elif path == f"{PREFIX}/wp-content/plugins/{slug}/readme.txt":
            version = last if MODE == "vuln" else fixed
            self._send(200, f"\ufeff{title}\r\nContributors: x\r\nStable Tag: {version}\r\n\r\n"
                            f"== Changelog ==\r\n= {version} =\r\n* change\r\n= 1.0.0 =\r\n")
        else:
            self._send(404, "Not found")

    def _tagdiv(self, path):
        theme = "OtherTheme" if MODE == "other" else "Newspaper"
        if path == f"{PREFIX}/":
            self._send(200, f'<html><head><link href="{PREFIX}/wp-content/plugins/td-composer/legacy/Newspaper/assets/css/td_legacy_main.css">'
                            "</head><body>News</body></html>", "text/html; charset=UTF-8")
        elif path == f"{PREFIX}/wp-content/themes/Newspaper/style.css":
            version = "12.7.3" if MODE == "vuln" else "12.7.4"
            self._send(200, f"/*\nTheme Name: {theme}\nTheme URI: https://tagdiv.com\nVersion: {version}\n*/\n", "text/css")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
