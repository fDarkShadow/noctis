#!/usr/bin/env python3
"""WordPress mock for the five SQL injection tests of CVE lot 2257.
WP2257_PRODUCT: cleverreach | mailerlite | tplayer | automotive | learts
WP2257_MODE: vuln | patched | other | noisy | noisy-fixed (delays every ml_checkout request) | echo (reflects the search form)
             | assets (no readme, plugin asset on the home page) | libs (no readme, only library assets)"""
import os
import re
import json
import time
from urllib.parse import urlsplit, parse_qs, unquote_plus
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PRODUCT = os.environ.get("WP2257_PRODUCT", "cleverreach")
MODE = os.environ.get("WP2257_MODE", "patched")
FIXED = MODE in ("patched", "noisy-fixed")
# slug, readme title, vulnerable version, fixed version
PRODUCTS = {
    "cleverreach": ("cleverreach-wp", "CleverReach\u00ae WP", "1.5.21", "1.5.22"),
    "mailerlite": ("woo-mailerlite", "MailerLite - WooCommerce integration", "3.1.2", "3.1.3"),
    "tplayer": ("tplayer-html5-audio-player-with-playlist", "tPlayer - Audio player", "1.1.2", "1.3.0"),
    "automotive": ("automotive", "Automotive Listings", "18.6", "18.7"),
    "learts": ("learts-addons", "Learts Addons", "1.7.4", "1.7.5"),
}
OWN_ASSET = {"automotive": "js/listings.js", "learts": "assets/js/learts-addons.js"}
SLUG, TITLE, OLD, NEW = PRODUCTS[PRODUCT]
VERSION = NEW if FIXED else OLD
FILTERS = [{"name": "Article ID", "query_key": "id"}, {"name": "Article Title", "query_key": "title"}]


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

    def _home(self):
        tags = ['<script src="/wp-includes/js/wp-emoji-release.min.js?ver=6.8"></script>']
        if PRODUCT in OWN_ASSET and MODE in ("assets", "libs"):
            base = f"/wp-content/plugins/{SLUG}/"
            tags.append(f'<script src="{base}assets/vendor/slick.js?ver=1.6.0"></script>')
            tags.append(f'<script src="{base}js/swiper.min.js?ver=11.0.5"></script>')
            tags.append(f'<link href="{base}css/style.css?ver=6.8">')
            tags.append(f'<script src="{base}js/intlTelInput.min.js?ver=17.0.8"></script>')
            tags.append(f'<script src="{base}assets/js/learts-admin.js?ver=1.0.0"></script>')
            if MODE == "assets":
                tags.append(f'<script src="{base}{OWN_ASSET[PRODUCT]}?ver={VERSION}"></script>')
        return "<html><head>" + "".join(tags) + "</head><body>Shop</body></html>"

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(404 if url.path != "/" else 200, "<html><title>Some site</title></html>")
        if url.path == f"/wp-content/plugins/{SLUG}/readme.txt" and MODE not in ("assets", "libs", "echo"):
            return self._send(200, f"=== {TITLE} ===\nStable tag: {VERSION}\n", "text/plain")
        if url.path == "/":
            if PRODUCT == "mailerlite" and url.query.startswith("ml_checkout="):
                m = re.search(r"' OR \(SELECT COUNT\(\*\) FROM \(SELECT SLEEP\((\d+)\)\)x\)=0",
                              unquote_plus(url.query))
                if MODE.startswith("noisy"):
                    time.sleep(4)
                elif MODE == "vuln" and m:
                    time.sleep(int(m.group(1)))
            return self._send(200, self._home())
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        form = {k: v[0] for k, v in parse_qs(data).items()}
        if PRODUCT != "cleverreach" or MODE == "other" or \
                "cleverreach_wp_controller=Article_Search" not in urlsplit(self.path).query:
            return self._send(200, "<html><title>Some site</title></html>")
        if form.get("get") == "filter":
            return self._send(200, json.dumps(FILTERS, separators=(",", ":")), "application/json")
        items = []
        ident = form.get("id", "")
        if MODE == "echo":
            items = [{"title": ident}]
        if FIXED and not ident.isdigit():
            return self._send(400, '{"success":false,"data":{"message":"Invalid ID parameter"}}', "application/json")
        m = re.search(r"UNION SELECT .*CONCAT\(0x([0-9a-f]+),0x([0-9a-f]+)\)", ident, re.I)
        if MODE == "vuln" and m:
            items = [{"title": bytes.fromhex(m.group(1) + m.group(2)).decode()}]
        self._send(200, json.dumps({"settings": {"type": "content"}, "items": items}, separators=(",", ":")),
                   "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443
