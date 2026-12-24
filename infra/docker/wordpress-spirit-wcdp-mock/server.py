#!/usr/bin/env python3
# Mock of WordPress version files for Spirit Framework and WooCommerce Designer Pro.
# LOT_PRODUCT: spirit | wcdp | wcdp-read (CVE-2025-10897 bounds) | wcdp-upload (CVE-2025-60219 bounds); LOT_MODE: vuln | patched; LOT_VARIANT: assets (no readme, the version is only on the
# home page), libs (home page carries bundled libraries only), other (another product under the same paths),
# mixed (assets disagree on the version), single (one unlisted library is the only versioned asset).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
VARIANT = os.environ.get("LOT_VARIANT", "")
PRODUCTS = {"spirit": ("spirit-framework", "Spirit Framework", "1.2.14", "1.2.15"),
            "wcdp": ("wc-designer-pro", "WooCommerce Designer Pro", "1.9.26", "1.9.27"),
            "wcdp-upload": ("wc-designer-pro", "WooCommerce Designer Pro", "1.9.24", "1.9.25"),
            "wcdp-read": ("wc-designer-pro", "WooCommerce Designer Pro", "1.9.28", "1.9.31")}


def pages():
    out = {}
    if PRODUCT not in PRODUCTS:
        return out
    slug, name, bad, good = PRODUCTS[PRODUCT]
    base = "/wp-content/plugins/%s/" % slug
    ver = bad if VULN else good
    if VARIANT not in ("assets", "libs", "mixed", "single"):
        title = "Another Plugin" if VARIANT == "other" else name
        out[base + "readme.txt"] = "=== %s ===\nStable tag: %s\n" % (title, ver)
    libs = ('<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>\n'
            '<link href="%sassets/libs/select2/select2.min.css?ver=1.0.0">\n'
            '<script src="%sassets/js/fabric.min.js?ver=1.1.0"></script>\n') % (base, base)
    own = '<script src="%sassets/js/frontend.min.js?ver=%s"></script>\n' % (base, ver)
    style = '<link href="%sassets/css/frontend.css?ver=%s">\n' % (base, ver)
    if VARIANT == "assets":
        out["/"] = "<html>\n" + libs + own + style + "</html>\n"
    elif VARIANT == "single":
        out["/"] = "<html>\n" + libs + '<script src="%sassets/js/widget-lib.js?ver=1.1.0"></script>\n</html>\n' % base
    elif VARIANT == "mixed":
        lib = '<script src="%sassets/js/unlisted-widget.js?ver=1.0.0"></script>\n' % base
        out["/"] = "<html>\n" + lib + own + "</html>\n"
    elif VARIANT == "libs":
        out["/"] = "<html>\n" + libs + "</html>\n"
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = pages().get(self.path)
        data = (body if body is not None else "Not found").encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
