#!/usr/bin/env python3
"""readme.txt of five WordPress plugins: WP Data Access, NextGEN Gallery, AcyMailing,
SiteSkite, YITH WooCommerce Ajax Search.

LOT182_PRODUCT: wpda | ngg | acym | siteskite | yith
LOT182_MODE:    vuln | patched
LOT182_VARIANT: "" | other (same path, another plugin)
LOT182_PREFIX:  WordPress installed in a sub-directory
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

PRODUCT = os.environ.get("LOT182_PRODUCT", "wpda")
VULN = os.environ.get("LOT182_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT182_VARIANT", "")
PREFIX = os.environ.get("LOT182_PREFIX", "")

# product -> (slug, readme title, contributors, last affected, fixed)
PLUGINS = {
    "wpda": ("wp-data-access", "WP Data Access \u2013 App Builder for Tables, Forms, Charts, Maps & Dashboards", "wpdataaccess", "5.5.84", "5.5.85"),
    "ngg": ("nextgen-gallery", "Photo Gallery, Sliders, Proofing and Themes - NextGEN Gallery", "photocrati, imagely", "4.5.0", "4.5.1"),
    "acym": ("acymailing", "AcyMailing - An Ultimate Newsletter Plugin and Marketing Automation Solution for WordPress", "acyba", "11.0.5", "11.1.0"),
    "siteskite": ("siteskite", "SiteSkite MCP AI - Connector for Claude, ChatGPT, Cursor & WordPress WebOps", "siteskite", "2.1.8", "2.2.0"),
    "yith": ("yith-woocommerce-ajax-search", "YITH WooCommerce Ajax Search", "yithemes", "2.28.0", "2.28.1"),
}
SLUG, TITLE, CONTRIBUTORS, OLD, NEW = PLUGINS[PRODUCT]
VERSION = OLD if VULN else NEW
if VARIANT == "other":
    TITLE, CONTRIBUTORS = "Another Plugin", "someone"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if urlsplit(self.path).path == "%s/wp-content/plugins/%s/readme.txt" % (PREFIX, SLUG):
            code = 200
            body = "=== %s ===\nContributors: %s\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Change.\n" % (
                TITLE, CONTRIBUTORS, VERSION, VERSION)
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
