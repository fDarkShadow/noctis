#!/usr/bin/env python3
"""K Elements, ARPrice, Fancy Product Designer and SSL Wireless SMS Notification version pages.

LOT_PRODUCT: kel | arp | fpd | sslw
LOT_MODE:    vuln | patched | other (no such plugin) | asset (version only in a page asset)
             | wpver (the plugin asset carries the WordPress version) | libs (only bundled libraries)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "kel")
MODE = os.environ.get("LOT_MODE", "patched")

# slug, readme title, affected release, fixed release, own asset
PLUGINS = {
    "kel": ("k-elements", "K Elements", "5.3.1", "5.4.0", "assets/js/k-elements.min.js"),
    "arp": ("arprice", "ARPrice - WordPress Pricing Table", "4.1.3", "4.2", "js/arprice.js"),
    "fpd": ("fancy-product-designer", "Fancy Product Designer", "6.4.3", "6.4.4",
            "assets/js/FancyProductDesigner-all.min.js"),
    "sslw": ("ssl-wireless-sms-notification", "SSL Wireless SMS Notification", "3.5.0", "3.6.0", "lib/sslw.js"),
}
SLUG, TITLE, OLD, NEW, ASSET = PLUGINS[PRODUCT]
VERSION = NEW if MODE == "patched" else OLD
BASE = "/wp-content/plugins/" + SLUG + "/"
# a WordPress release that falls in the affected range of the product
WPVER = {"kel": "5.3.1", "arp": "4.1.3", "fpd": "6.4.3", "sslw": "3.5.0"}[PRODUCT]


def home():
    if MODE == "other":
        return '<html><script src="/wp-content/plugins/other/a.js?ver=1.0"></script></html>'
    head = '<meta name="generator" content="WordPress %s" />' % WPVER if MODE == "wpver" else ""
    tags = '<script src="%sassets/js/swiper.min.js?ver=3.4.2"></script>' % BASE
    if MODE != "libs":
        ver = WPVER if MODE == "wpver" else VERSION
        tags += '<script src="%s%s?ver=%s"></script>' % (BASE, ASSET, ver)
    return "<html><head>%s%s</head><body>mock</body></html>" % (head, tags)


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

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            return self._send(200, home())
        if MODE not in ("other", "asset", "wpver", "libs") and path == BASE + "readme.txt":
            return self._send(200, "=== %s ===\r\nStable tag: %s\r\n" % (TITLE, VERSION), "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
