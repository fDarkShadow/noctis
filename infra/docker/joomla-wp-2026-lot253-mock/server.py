#!/usr/bin/env python3
"""Version files of ChronoForms, Events Booking, Music Player for WooCommerce and Premmerce Brands.

L253_PRODUCT: cf | eb | wcmp | brands
L253_MODE:    vuln | patched
L253_VARIANT: "" | other (same path, another extension) | j3 (eb: Joomla 3 line, 4.9.6 / 4.9.7)
              | oldtitle (brands: readme title and release of the 1.2.6 era)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

PRODUCT = os.environ.get("L253_PRODUCT", "cf")
VULN = os.environ.get("L253_MODE", "patched") == "vuln"
VARIANT = os.environ.get("L253_VARIANT", "")

# product -> (path, title, last affected, first fixed)
PRODUCTS = {
    "cf": ("/administrator/components/com_chronoforms8/chronoforms8.xml", "ChronoForms8", "8.0.53", "8.0.54"),
    "eb": ("/administrator/components/com_eventbooking/eventbooking.xml", "com_eventbooking", "5.11.0", "5.12.0"),
    "wcmp": ("/wp-content/plugins/music-player-for-woocommerce/readme.txt", "Music Player for WooCommerce", "1.9.4", "1.9.5"),
    "brands": ("/wp-content/plugins/premmerce-woocommerce-brands/readme.txt", "Premmerce Brands for WooCommerce", "1.2.16", "1.2.17"),
}
PATH, TITLE, OLD, NEW = PRODUCTS[PRODUCT]
if PRODUCT == "eb" and VARIANT == "j3":
    OLD, NEW = "4.9.6", "4.9.7"
VERSION = OLD if VULN else NEW
if PRODUCT == "brands" and VARIANT == "oldtitle":
    TITLE, VERSION = "Premmerce WooCommerce Brands", "1.2.6"
if VARIANT == "other":
    TITLE = "Another Extension"


def document():
    if PATH.endswith(".xml"):
        return ('<?xml version="1.0" encoding="utf-8"?>\n<extension type="component" method="upgrade">\n'
                "  <name>%s</name>\n  <version>%s</version>\n</extension>\n" % (TITLE, VERSION)), "application/xml"
    bom = "\ufeff" if PRODUCT == "wcmp" else ""
    return "%s=== %s ===\r\nContributors: example\r\nStable tag: %s\r\n" % (bom, TITLE, VERSION), "text/plain"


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
        if urlsplit(self.path).path == PATH:
            body, ct = document()
            return self._send(200, body, ct)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
