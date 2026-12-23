#!/usr/bin/env python3
"""Version files of WordPress themes and plugins (static pages only).

WPLOT_PRODUCT: barista | foton | biagiotti | multiparcels
WPLOT_MODE:    vuln | patched
WPLOT_VARIANT: "" | other (same paths, another product) | theme-only (foton/biagiotti without plugin readme)
WPLOT_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("WPLOT_PRODUCT", "barista")
VULN = os.environ.get("WPLOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPLOT_VARIANT", "")
PREFIX = os.environ.get("WPLOT_PREFIX", "")


def pick(vulnerable, fixed):
    return vulnerable if VULN else fixed


def style(name, version):
    return "/*\nTheme Name: %s\nAuthor: Example\nVersion: %s\n*/\n" % (name, version)


def files():
    other = VARIANT == "other"
    if PRODUCT == "barista":
        name = "Barista Coffee Shop" if other else "Barista"
        return {"/wp-content/themes/barista/style.css": style(name, pick("2.5.1", "2.6"))}
    if PRODUCT in ("foton", "biagiotti"):
        theme = PRODUCT.capitalize()
        core = "Another Plugin" if other else "%s Core" % theme
        core_version = pick("1.1.1", "1.2") if PRODUCT == "foton" else pick("2.1.1", "2.1.2")
        theme_version = pick("1.1.1", "1.4") if PRODUCT == "foton" else pick("3.1", "3.1.2")
        css = style("Twenty Twenty-Four" if other else theme, theme_version)
        out = {"/wp-content/themes/%s/style.css" % PRODUCT: css}
        if VARIANT != "theme-only":
            out["/wp-content/plugins/%s-core/readme.txt" % PRODUCT] = (
                "=== %s ===\nStable tag: %s\n" % (core, core_version))
        return out
    title = "Another Shipping Plugin" if other else "MultiParcels Shipping For WooCommerce"
    version = pick("1.30.36", "1.30.37")
    # the shipped readme.txt uses CR-only line endings
    readme = "=== %s ===\rContributors: multiparcels\rStable tag: %s\r\r== Changelog ==\r\r= %s =\rFix\r" % (title, version, version)
    return {"/wp-content/plugins/multiparcels-shipping-for-woocommerce/readme.txt": readme}


FILES = files()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        body = FILES.get(path[len(PREFIX):]) if path.startswith(PREFIX + "/") else None
        data = (body if body is not None else "Not found").encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
