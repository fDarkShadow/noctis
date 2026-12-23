#!/usr/bin/env python3
"""WordPress with WP BASE Booking, Listdom, OMGF Pro, Active Products Tables and Geo Mashup."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT131_MODE", "patched") == "vuln"
OTHER = os.environ.get("LOT131_OTHER") == "1"  # a site without any of these plugins
BLOCK = os.environ.get("LOT131_BLOCK") == "1"  # probes filtered in front of the site
CATCHALL = os.environ.get("LOT131_CATCHALL") == "1"  # answers every request with the same page
NOREADME = os.environ.get("LOT131_NOREADME") == "1"  # plugin readme files not served

READMES = {
    "wp-base-booking-of-appointments-services-and-events": (
        "=== WP BASE Booking of Appointments, Services and Events ===", "6.3.0", "6.3.1"),
    "listdom": ("=== Listdom: AI-powered Business Directory with Classifieds Ads Listings ===", "5.6.0", "5.7.0"),
    "host-google-fonts-pro": ("=== OMGF Pro ===", "5.2.7", "5.2.8"),
    "profit-products-tables-for-woocommerce": ("=== Active Products Tables for WooCommerce ===", "1.1.1", "2.1.2"),
    "geo-mashup": ("=== Geo Mashup ===", "1.13.18", "1.13.19"),
}
PAGE = "<!DOCTYPE html><html><head><title>Site</title>%s</head><body>" + "<p>Welcome to our site.</p>" * 40 + "</body></html>"
OPML = '<?xml version="1.0"?>\n<opml version="1.0"><head><title>Links</title></head><body></body></opml>\n'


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

    def _page(self, extra=""):
        head = ""
        if not OTHER:
            ver = READMES["host-google-fonts-pro"][1 if VULN else 2]
            head = f'<script src="/wp-content/plugins/host-google-fonts-pro/assets/js/front.min.js?ver={ver}"></script>'
        self._send(200, PAGE % head + extra)

    def do_GET(self):
        url = urlsplit(self.path)
        if CATCHALL:
            # Looks like every product at once: readme gates and probe markers in one reply
            return self._send(200, "\n".join(r[0] for r in READMES.values()) + "\n" + OPML
                              + '<div class="woot-data-table woot-woocommerces-show-cart"></div>{"total":1}' + "x" * 600)
        m = re.fullmatch(r"/wp-content/plugins/([^/]+)/readme\.txt", url.path)
        if m and m[1] in READMES and not OTHER and not NOREADME:
            name, old, new = READMES[m[1]]
            return self._send(200, f"{name}\nStable tag: {old if VULN else new}\n", "text/plain")
        if url.path != "/":
            return self._send(404, "Not found")
        if parse_qs(url.query).get("action_app") == ["error_scrape"] and not OTHER:
            if BLOCK:
                return self._send(403, "Forbidden")
            if VULN:
                return self._send(200, "")
        self._page()

    def do_POST(self):
        url = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        if CATCHALL or OTHER:
            return self.do_GET()
        if BLOCK:
            return self._send(403, "Forbidden")
        if url.path == "/wp-admin/admin-ajax.php":
            action = form.get("action")
            if action == "lsd_list_sort":
                return self._listdom(form.get("atts[lsd_sorts][options][lsd_noctis][meta_type]", ""))
            if action == "woot_get_smth" and form.get("post_id") == "-1":
                return self._woot(form.get("what", ""))
            return self._send(400, "0")
        if url.path == "/" and "location_text" in form:
            if VULN and form.get("template") == "../../../../wp-links-opml":
                return self._page(OPML)
            return self._page('<div class="geo-mashup-search">No locations were found.</div>')
        self._page()

    def _listdom(self, meta_type):
        total = 2
        if VULN and "UNION SELECT 2" in meta_type:
            total = None  # the failed query leaves no count
        self._send(200, json.dumps({"success": 1, "html": "", "count": total or 0, "total": total}), "application/json")

    def _woot(self, what):
        try:
            table = json.loads(what)["id"]
        except (ValueError, KeyError, TypeError):
            return self._send(200, "")
        classes = "data-table-23 woot-data-table woot_woocommerce_tables"
        m = re.search(r"UNION SELECT .*,0x([0-9a-f]+),0$", str(table))
        if VULN and m and bytes.fromhex(m[1]) == b'{"is_cart_shown":1}':
            classes += " woot-woocommerces-show-cart"
        self._send(200, f'<div class="woot-content-in-popup"><div class="{classes}"></div></div>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
