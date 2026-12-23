#!/usr/bin/env python3
"""Version files of commercial WordPress products (static pages only).

LOT147_PRODUCT: tonda | affiliate-pro | wpcafe-pro
LOT147_MODE:    vuln | patched
LOT147_VARIANT: "" | other (same paths, another product) | assets (no readme) | wpver (WordPress ?ver= only) | nocore
LOT147_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("LOT147_PRODUCT", "tonda")
VULN = os.environ.get("LOT147_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT147_VARIANT", "")
PREFIX = os.environ.get("LOT147_PREFIX", "")

# product -> (vulnerable version, fixed version)
VERSIONS = {"tonda": ("2.5", "2.6"), "affiliate-pro": ("8.9.1", "8.9.2"), "wpcafe-pro": ("3.0.14", "3.0.15")}
PLUGINS = {"affiliate-pro": ("wp-wc-affiliate-program", "Affiliate Pro - Affiliate Program for WooCommerce",
                             "assets/js/affiliate.js"),
           "wpcafe-pro": ("wpcafe-pro", "WP Cafe Pro", "assets/js/wpc-public.js")}
VERSION = VERSIONS[PRODUCT][0 if VULN else 1]


def link(path, ver):
    return '<script src="%s/wp-content/%s?ver=%s"></script>' % (PREFIX, path, ver)


def files():
    if PRODUCT == "tonda":
        name = "Tonda Child" if VARIANT == "other" else "Tonda"
        css = "/*\nTheme Name: %s\nAuthor: Select Themes\nVersion: %s\n*/\n" % (name, VERSION)
        core = "" if VARIANT == "nocore" else link("plugins/tonda-core/assets/js/tonda-core.min.js", "6.9")
        return {"/wp-content/themes/tonda/style.css": css, "/": "<html>%s</html>" % core}
    slug, name, asset = PLUGINS[PRODUCT]
    base = "plugins/%s/" % slug
    readme = "/wp-content/%sreadme.txt" % base
    if VARIANT == "other":
        return {readme: "=== Another Plugin ===\nStable tag: 1.0\n",
                "/": link("plugins/other/assets/js/wpc-public.js", VERSION)}
    if VARIANT == "wpver":
        # asset versioned with the WordPress release, and a bundled library with its own version
        return {"/": link(base + asset, "7.0") + link(base + "assets/js/flatpickr.min.js", "3.0.1")}
    home = "<html>%s</html>" % link(base + asset, VERSION)
    if VARIANT == "assets":
        return {"/": home}
    return {readme: "=== %s ===\nContributors: example\nStable tag: %s\n" % (name, VERSION), "/": home}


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
