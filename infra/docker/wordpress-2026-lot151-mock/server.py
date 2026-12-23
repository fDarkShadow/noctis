#!/usr/bin/env python3
"""WordPress plugins: Mobile App for WooCommerce, Visitor Traffic Pro, ePayco, Music Player,
Beautiful Taxonomy Filters.

LOT151_PRODUCT: mafw | vtrts | epayco | wcmp | btf
LOT151_MODE:    vuln | patched
LOT151_VARIANT: "" | other (same paths, another plugin) | nofilter (btf: readme only)
                | long (btf: filter form past 32 KiB of the page)
                | noreadme (vtrts: front script only) | wpver (vtrts: script versioned by WordPress)
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("LOT151_PRODUCT", "mafw")
VULN = os.environ.get("LOT151_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT151_VARIANT", "")

# product -> (slug, readme name, readme title, last affected, fixed, UTF-8 BOM)
PLUGINS = {
    "mafw": ("mobile-app-for-woocommerce", "readme.txt", "Mobile App for WooCommerce: ShopApper Mobile App Builder Service for WooCommerce", "0.4.62", "0.4.63", False),
    "vtrts": ("visitors-traffic-real-time-statistics-pro", "readme.txt", "Visitor Traffic Real Time Statistics Pro", "11.17", "11.18", False),
    "epayco": ("epayco-gateway", "readme.txt", "ePayco Plugin for WooCommerce", "8.4.6", "8.4.7", False),
    "wcmp": ("music-player-for-woocommerce", "readme.txt", "Music Player for WooCommerce", "1.8.9", "1.9.0", True),
    "btf": ("beautiful-taxonomy-filters", "README.txt", "Beautiful taxonomy filters", "2.4.6", "2.4.7", False),
}
SLUG, README, TITLE, OLD, NEW, BOM = PLUGINS[PRODUCT]
VERSION = OLD if VULN else NEW
if VARIANT == "other":
    TITLE = "Another Plugin"

FILTER = """<html><body><button data-nonce="ffffffffff">Like</button><form method="POST" id="beautiful-taxonomy-filters-form">
<input type="hidden" name="post_type" value="book" />
<select data-taxonomy="genre" data-options="{}" data-nonce="0a1b2c3d4e"  name='select-genre' class='beautiful-taxonomy-filters-select'>
<option value="0">All</option></select></form></body></html>"""
TERMS = '{"genre":[{"term_count":"1","term_id":"2","term_name":"Fiction","term_slug":"fiction","taxonomy":"genre"}]}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/%s/%s" % (SLUG, README) and VARIANT not in ("noreadme", "wpver"):
            text = "=== %s ===\nContributors: example\nStable tag: %s\n" % (TITLE, VERSION)
            return self._send(200, ("\ufeff" if BOM else "") + text, "text/plain")
        if path == "/":
            html = "<html>Just another WordPress site"
            if PRODUCT == "vtrts" and VARIANT != "other":
                ver = "8.0.1" if VARIANT == "wpver" else VERSION
                html += '<script src="/wp-includes/js/wp-embed.min.js?ver=%s"></script>' % ("8.0.1")
                html += '<script src="/wp-content/plugins/%s/js/front.js?ver=%s"></script>' % (SLUG, ver)
            if PRODUCT == "btf" and VARIANT not in ("nofilter", "other"):
                html += '<a href="/books/">Books</a>'
            return self._send(200, html + "</html>")
        if path == "/books/" and PRODUCT == "btf" and VARIANT not in ("nofilter", "other"):
            pad = "<style>" + "a{}" * 16000 + "</style>" if VARIANT == "long" else ""
            return self._send(200, pad + FILTER)
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = parse_qs(body)
        if (PRODUCT != "btf" or VARIANT in ("nofilter", "other")
                or urlsplit(self.path).path != "/wp-admin/admin-ajax.php"
                or form.get("action") != ["update_filters_callback"]):
            return self._send(404, "Not found")
        if form.get("nonce") != ["0a1b2c3d4e"]:
            return self._send(200, "What do you think you're doing son?")
        term = form.get("selects[0][term]", ["0"])[0]
        taxonomy = form.get("selects[0][taxonomy]", [""])[0]
        broken = VULN and term != "0" and "'" in taxonomy
        self._send(200, "[]" if broken else TERMS)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
