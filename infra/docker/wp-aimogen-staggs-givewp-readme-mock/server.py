#!/usr/bin/env python3
"""WordPress plugin readme mock for CVE-2026-57719, 57811, 52704, 78287 and 82222.

MOCK_PRODUCT picks the plugin. MOCK_MODE: vuln (readme of the last affected release), patched (first fixed release),
subdir (affected readme under /wordpress), other (another plugin's readme with an old version),
oldtitle (Realtyna readme titled as before 4.0.2). For aimogen only,
without a readme: asset (assets at 2.8.0 on the home page), asset_patched (2.8.3.1), asset_ambiguous (2.8.3),
libs (bundled library assets only),
asset_foreign (an unknown 1.x library alone)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

PRODUCTS = {
    "aimogen": ('aimogen-pro', 'readme.txt', 'Aimogen Pro - AI Content Writer', '2.8.3', '2.8.3.1'),
    "realtyna": ('real-estate-listing-realtyna-wpl', 'readme.txt', 'Realtyna Organic IDX plugin + WPL Real Estate', '5.2.0', '5.3.0'),
    "pib": ('woo-pdf-invoice-builder', 'readme.txt', 'PDF Builder for WooCommerce. Create invoices,packing slips and more', '2.0.8', '2.0.9'),
    "staggs": ('staggs', 'README.txt', 'STAGGS - Product Configurator Toolkit', '3.3.0', '3.4.0'),
    "give": ('give', 'readme.txt', 'GiveWP - Donation Plugin and Fundraising Platform', '4.16.7.1', '4.16.7.2'),
}
SLUG, README, TITLE, VULN, FIXED = PRODUCTS[os.environ.get("MOCK_PRODUCT", "aimogen")]
MODE = os.environ.get("MOCK_MODE", "patched")
BASE = "/wp-content/plugins/aiomatic-automatic-ai-content-writer/"
ASSETS = {
    "asset": [BASE + "scripts/forms-front.js?ver=2.8.0"],
    "asset_patched": [BASE + "res/unlisted-widget/widget.js?ver=1.0.0", BASE + "scripts/forms-front.js?ver=2.8.3.1"],
    "asset_foreign": [BASE + "res/foo/bar.js?ver=1.2.3"],
    "asset_ambiguous": [BASE + "scripts/forms-front.js?ver=2.8.3"],
    "libs": [BASE + "js/swiper.min.js?ver=2.0.1", BASE + "res/select2/select2.js?ver=1.0.0",
             BASE + "styles/form-front.css?ver=6.8.1"],
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        prefix = "/wordpress" if MODE == "subdir" else ""
        if path == "%s/wp-content/plugins/%s/%s" % (prefix, SLUG, README) and MODE in ("vuln", "patched", "subdir", "other", "oldtitle"):
            title = {"other": "Some Other Plugin", "oldtitle": "WPL Real Estate"}.get(MODE, TITLE)
            version = FIXED if MODE == "patched" else VULN
            return self._send(200, "=== %s ===\nContributors: mock\nStable tag: %s\n" % (title, version))
        if path == "/":
            tags = "".join('<script src="%s"></script>' % a for a in ASSETS.get(MODE, []))
            return self._send(200, "<html><head>%s</head><body>blog</body></html>" % tags, "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
