#!/usr/bin/env python3
# Version-file mock for the WordPress tests of lot 6017. LOT_PRODUCT picks the product, LOT_MODE vuln|patched the release,
# LOT_HANDLER: "other" (another product's header), "catchall" (the same page for every path).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "sellbtc")
HANDLER = os.environ.get("LOT_HANDLER", "")

PRODUCTS = {
    "sellbtc": ("plugins", "sell-btc-by-hayyatapps", "Sell BTC - Cryptocurrency Selling  Calculator", "1.5", "1.6"),
    "sureforms": ("plugins", "sureforms", "SureForms - Contact Form, Payment Form & Other Custom Form Builder", "2.2.0", "2.2.1"),
    "frontendadmin": ("plugins", "acf-frontend-form-element", "Frontend Admin by DynamiApps", "3.28.23", "3.28.24"),
    "formgent": ("plugins", "formgent", "FormGent – Next-Gen AI Form Builder for WordPress", "1.9.2", "1.10.0"),
    "slimstat": ("plugins", "wp-slimstat", "SlimStat Analytics", "5.3.4", "5.3.5"),
}
KIND, SLUG, TITLE, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = VULN_VERSION if VULN else FIXED_VERSION
FILE = "readme.txt" if KIND == "plugins" else "style.css"


def version_file(title):
    if KIND == "themes":
        return f"/*\nTheme Name: {title}\nAuthor: x\nVersion: {VERSION}\n*/\n"
    return f"=== {title} ===\nContributors: x\nStable tag: {VERSION}\n\n== Changelog ==\n= {VERSION} =\n* notes\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if HANDLER == "catchall":
            return self._send(200, f"<html><body>{TITLE} version {VERSION}</body></html>")
        if self.path == f"/wp-content/{KIND}/{SLUG}/{FILE}":
            return self._send(200, version_file("Another Product" if HANDLER == "other" else TITLE))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
