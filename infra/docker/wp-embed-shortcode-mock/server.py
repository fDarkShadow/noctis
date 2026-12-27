#!/usr/bin/env python3
"""WordPress stand-in for the shortcode-execution tests. PLUGIN_SLUG picks the plugin.

MOCK_MODE: vuln, patched, readme (vulnerable release whose entry point does not answer),
other (another product) or echo (a server that reflects every request).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_EMBED_MODE", "patched") == "vuln"
SLUG = os.environ.get("PLUGIN_SLUG", "")
MODE = os.environ.get("MOCK_MODE") or ("vuln" if VULN else "patched")

# slug: (readme file, title, vulnerable release, later release)
PLUGINS = {
    "infographic-and-list-builder-ilist": ("readme.txt", "AI Infographic Maker", "4.9.0", "5.0.0"),
    "simple-link-directory": ("readme.txt", "Simple Link Directory", "8.4.4", "8.4.6"),
    "cf7-styler": ("README.txt", "Design for Contact Form 7 Style WordPress Plugin - CF7 WOW Styler", "1.9.0", "1.9.1"),
    "woo-coupon-usage": ("readme.txt", "Coupon Affiliates - Affiliate Plugin for WooCommerce", "5.16.7.1", "5.16.7.2"),
    "share-buttons": ("readme.txt", "Social Share Buttons for WordPress", "2.7", "2.8"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _entry(self, query):
        """Value the plugin would hand to do_shortcode, and the text around it."""
        get = {k: v[0] for k, v in query.items()}
        if SLUG == "infographic-and-list-builder-ilist" and get.get("pagename") == "embed-ilist":
            return get.get("mode", ""), "[/qcld-ilist]"
        if SLUG == "simple-link-directory" and get.get("pagename") == "embed-link":
            return get.get("mode", ""), "[/qcopd-directory]"
        if SLUG == "cf7-styler" and get.get("cf7cstmzr-form"):
            return get["cf7cstmzr-form"], '<div id="style-preview-container"></div>'
        if SLUG == "woo-coupon-usage" and get.get("page_id") == "15":
            asset = '<link href="/wp-content/plugins/woo-coupon-usage/css/style.css">'
            return get.get("couponid", ""), asset
        return None

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html>" + unquote(self.path) + " " + self.path + "</html>")
        if MODE == "other" or SLUG not in PLUGINS:
            return self._send(404, "Not found")
        readme, title, old, new = PLUGINS[SLUG]
        if url.path == f"/wp-content/plugins/{SLUG}/{readme}":
            version = new if MODE == "patched" else old
            body = f"=== {title} ===\nContributors: x\nStable tag: {version}\n"
            return self._send(200, body, "text/plain")
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if SLUG == "woo-coupon-usage" and route == "/wp/v2/pages":
            if MODE != "readme" and query.get("search", [""])[0] == "couponaffiliates-user":
                return self._send(200, '[{"id":15,"link":"/my-coupons/"}]', "application/json")
            return self._send(200, "[]", "application/json")
        entry = self._entry(query)
        if entry and MODE != "readme":
            value, around = entry
            if MODE == "patched":
                value = re.sub(r"[\[\]]", "", value)
            found = re.search(r"\[caption width=1 id=([a-z0-9]+) caption=zz\]", value)
            if found:
                mark = found.group(1)
                value = (f'<figure id="{mark}" class="wp-caption alignnone">x<figcaption id="caption-{mark}" '
                         'class="wp-caption-text">zz</figcaption></figure>')
            return self._send(200, f"<html><body>{value}{around}</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
