#!/usr/bin/env python3
"""Public version markers of commercial WordPress plugins (static pages only).

LOT356_PRODUCT: wp-jobsearch | powerpack-elements | loginpress-pro | user-registration-stripe | thrive-apprentice
LOT356_MODE:    vuln | patched
LOT356_VARIANT: "" (page asset and readme) | readme (no asset) | other (another product) | libs (bundled libraries only)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("LOT356_PRODUCT", "wp-jobsearch")
VULN = os.environ.get("LOT356_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT356_VARIANT", "")

# slug -> (readme title, own asset, vulnerable version, fixed version)
PRODUCTS = {
    "wp-jobsearch": ("WP JobSearch", "js/jobsearch-plugin.js", "3.2.7", "3.2.8"),
    "powerpack-elements": ("PowerPack Pro for Elementor", "assets/js/min/frontend.min.js", "2.12.15", "2.13.0"),
    "loginpress-pro": ("LoginPress Pro", "assets/js/captcha.js", "6.2.2", "6.2.3"),
    "user-registration-stripe": ("User Registration Stripe", "assets/js/frontend/user-registration-stripe.min.js", "1.3.12", "1.3.13"),
    "thrive-apprentice": ("Thrive Apprentice", "js/dist/frontend.min.js", "10.8.10.1", "10.8.10.2"),
}
NAME, ASSET, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = VULN_VERSION if VULN else FIXED_VERSION
BASE = "/wp-content/plugins/%s/" % PRODUCT


def script(path, version):
    return '<script src="%s%s?ver=%s"></script>' % (BASE, path, version)


def files():
    if VARIANT == "other":
        return {"/": '<html><script src="/wp-content/plugins/another/js/app.js?ver=1.0.0"></script></html>',
                BASE + "readme.txt": "=== Another Plugin ===\nStable tag: 1.0.0\n"}
    if VARIANT == "libs":
        return {"/": "<html>" + script("assets/vendor/swiper/swiper.min.js", "1.0.1")
                + script("assets/lib/tooltipster/tooltipster.js", "1.0.2") + script("libs/spectrum.js", "1.0.3")
                + script("assets/js/select2.min.js", "1.0.4") + script("thrive-dashboard/js/dist/frontend.min.js", "1.0.5")}
    readme = "=== %s ===\nStable tag: %s\n" % (NAME, VERSION)
    if VARIANT == "readme":
        return {BASE + "readme.txt": readme}
    return {"/": "<html>" + script(ASSET, VERSION) + '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
            + '<script src="/wp-content/themes/x/js/slick.js"></script><a href="/bootstrap-guide/">x</a></html>', BASE + "readme.txt": readme}


FILES = files()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = FILES.get(self.path.split("?", 1)[0])
        data = (body if body is not None else "Not found").encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
