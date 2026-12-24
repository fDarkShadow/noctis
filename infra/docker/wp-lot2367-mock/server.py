#!/usr/bin/env python3
"""Static version pages of CTUsers, WooCommerce Loyal Customers, Print Science Designer and the Arrival theme.

WPL_PRODUCT: ctuser | woocommerce-loyal-customer | print-science-designer | arrival
WPL_MODE:    vuln (highest affected version) | patched (first version outside the range)
WPL_VARIANT: "" | other (same path, another product) | asset (ctuser: no readme, versioned assets on the home page)
             | libs (ctuser: home page lists only bundled libraries)
WPL_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# slug -> (readme / theme title, highest affected version, first version outside the range)
PRODUCTS = {
    "ctuser": ("CTUsers", "1.0.0", "1.0.1"),
    "woocommerce-loyal-customer": ("WooCommerce Loyal Customers", "2.6", "2.6.1"),
    "print-science-designer": ("Plugin Name", "1.3.155", "1.3.156"),
    "arrival": ("Arrival", "1.4.5", "1.4.6"),
}

PRODUCT = os.environ.get("WPL_PRODUCT", "ctuser")
TITLE, AFFECTED, FIXED = PRODUCTS[PRODUCT]
VERSION = AFFECTED if os.environ.get("WPL_MODE", "patched") == "vuln" else FIXED
VARIANT = os.environ.get("WPL_VARIANT", "")
PREFIX = os.environ.get("WPL_PREFIX", "")


def page():
    """(path, content type, body) of the pages this site serves."""
    other = VARIANT == "other"
    if PRODUCT == "arrival":
        name = "Twenty Twenty-Four" if other else TITLE
        body = "/*!\nTheme Name: %s\nAuthor: Example\nVersion: %s\n*/\n" % (name, VERSION)
        return {PREFIX + "/wp-content/themes/arrival/style.css": ("text/css", body)}
    base = PREFIX + "/wp-content/plugins/" + PRODUCT
    if VARIANT in ("asset", "libs"):
        tags = '<script src="%s/assets/libs/swiper/swiper.min.js?ver=1.0.0"></script>\n' % base
        tags += '<link href="%s/assets/css/select2.min.css?ver=1.0.0">\n' % base
        if VARIANT == "asset":
            tags += '<script src="%s/assets/js/ct-user-form.js?ver=%s"></script>\n' % (base, VERSION)
        return {PREFIX + "/": ("text/html", "<html><head>\n" + tags + "</head></html>\n")}
    title = "Another Plugin" if other else TITLE
    about = "Another plugin." if other else "%s for WooCommerce." % (
        "The Print Science Designer" if PRODUCT == "print-science-designer" else TITLE)
    body = "\ufeff=== %s ===\nStable tag: %s\n\n%s\n" % (title, VERSION, about)
    return {base + "/readme.txt": ("text/plain", body)}


PAGES = page()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        ctype, body = PAGES.get(self.path.split("?", 1)[0], ("text/plain", None))
        found = body is not None
        data = (body if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
