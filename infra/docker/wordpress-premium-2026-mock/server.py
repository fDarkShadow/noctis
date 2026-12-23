#!/usr/bin/env python3
"""Version files of commercial WordPress themes and plugins (static pages only).

WPPREM_PRODUCT: malmo | mrseo | hitek | blocksy-pro | wcpf | listingpro | solene | getaway | aperitif | idpay | ppv
WPPREM_MODE:    vuln | patched
WPPREM_VARIANT: "" | other (same paths, another product) | assets (no readme) | changelog (no readme)
WPPREM_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("WPPREM_PRODUCT", "malmo")
VULN = os.environ.get("WPPREM_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPPREM_VARIANT", "")
PREFIX = os.environ.get("WPPREM_PREFIX", "")

# product -> (vulnerable version, fixed version)
VERSIONS = {"malmo": ("2.2", "2.3"), "mrseo": ("2.0", "2.1"), "hitek": ("1.8.2", "1.8.3"),
            "blocksy-pro": ("2.1.28", "2.1.29"), "wcpf": ("2.0.5", "2.0.6"),
            "listingpro": ("2.9.10", "2.9.11"), "solene": ("3.4", "3.4.1"), "getaway": ("1.7", "1.8"),
            "aperitif": ("1.5", "1.6"), "idpay": ("2.2.5", "2.2.6"), "ppv": ("7.3.23", "7.3.24")}
READMES = {"idpay": ("woo-idpay-gateway", "IDPay Payment Gateway for Woocommerce"),
           "ppv": ("ppv-live-webcams", "Paid Videochat Turnkey Site &#8211; HTML5 PPV Live Webcams")}
THEMES = {"malmo": ("malmo", "Malmö"), "mrseo": ("mrseo", "Mr. SEO"), "hitek": ("xts-hitek", "Hitek"),
          "listingpro": ("listingpro", "Listingpro"), "solene": ("solene", "Solene"),
          "getaway": ("getaway", "Getaway"), "aperitif": ("aperitif", "Aperitif")}
VERSION = VERSIONS[PRODUCT][0 if VULN else 1]


def files():
    if PRODUCT in THEMES:
        slug, name = THEMES[PRODUCT]
        if VARIANT == "other":
            name = "Twenty Twenty-Four"
        css = "/*\nTheme Name: %s\nAuthor: Example\nVersion: %s\n*/\n" % (name, VERSION)
        return {"/wp-content/themes/%s/style.css" % slug: css}
    if PRODUCT in READMES:
        slug, name = READMES[PRODUCT]
        if VARIANT == "other":
            name = "Another Plugin"
        # the shipped IDPay readme.txt starts with a UTF-8 BOM
        bom = "\ufeff" if PRODUCT == "idpay" else ""
        readme = bom + "=== %s ===\nContributors: example\nStable tag: %s\n" % (name, VERSION)
        return {"/wp-content/plugins/%s/readme.txt" % slug: readme}
    if PRODUCT == "blocksy-pro":
        base = "/wp-content/plugins/blocksy-companion-pro/"
        if VARIANT == "other":
            # free plugin only: its own directory, never reported
            free = "/wp-content/plugins/blocksy-companion/"
            return {free + "readme.txt": "=== Blocksy Companion ===\nStable tag: 2.1.28\n",
                    "/": '<link href="%sstatic/bundle/main.min.css?ver=2.1.28">' % free}
        link = '<html><link rel="stylesheet" href="%s%sstatic/bundle/main.min.css?ver=%s" /></html>' % (PREFIX, base, VERSION)
        if VARIANT == "assets":
            return {"/": link}
        return {base + "readme.txt": "=== Blocksy Companion ===\nStable tag: %s\n" % VERSION, "/": link}
    base = "/wp-content/plugins/woocommerce-product-filters/"
    if VARIANT == "other":
        # same directory name, another publisher with a 1.x version
        return {base + "readme.txt": "=== Product Filters for WooCommerce ===\nContributors: woocommerce\nStable tag: 1.4.0\n",
                base + "changelog.txt": "*** Product Filters Changelog ***\n\n2021-04-12 - version 1.4.0\n"}
    log = "= %s =\nRelease date 13 January 2026\n\n* Fix: maintenance.\n" % VERSION
    if VARIANT == "changelog":
        return {base + "changelog.txt": log}
    return {base + "readme.txt": "=== WooCommerce Product Filters ===\nContributors: barn2media\nStable tag: %s\n" % VERSION,
            base + "changelog.txt": log}


FILES = files()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        body = None
        if path.startswith(PREFIX + "/"):
            body = FILES.get(path[len(PREFIX):])
        data = (body if body is not None else "Not found").encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
