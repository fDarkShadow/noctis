#!/usr/bin/env python3
"""WordPress mock for the five tests of lot 2267 (CVE-2025-49879, 49916, 52726, 60227, 67963).

MOCK_MODE: vuln or patched. LOT_MODE: "other" (none of the products), "assets" (no readme, versions on the home page),
"libs" (no readme, only bundled libraries on the home page).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
LOT = os.environ.get("LOT_MODE", "")
MVX = "4.2.23" if VULN else "4.2.24"
CPT = "3.0" if VULN else "3.1"
MOVIE = "1.1.5" if VULN else "1.1.6"
LITHO = "3.0" if VULN else "3.1"
PIPES = "1.4.3" if VULN else "1.4.4"


def readme(name, version):
    return "=== " + name + " ===\nContributors: mock\nStable tag: " + version + "\n"


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def home(self):
        head = '<meta name="generator" content="WordPress 6.8.1" />\n<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>\n'
        if LOT == "other":
            return head
        for slug, name, version in (("couponxxl-cpt", "couponxxl", CPT), ("movie-booking", "movie-booking", MOVIE)):
            head += '<script src="/wp-content/plugins/%s/assets/libs/swiper/swiper.min.js?ver=1.0.0"></script>\n' % slug
            head += '<link href="/wp-content/plugins/%s/assets/css/style.css?ver=1.0.0" />\n' % slug
            if LOT != "libs":
                head += '<script src="/wp-content/plugins/%s/assets/js/%s.js?ver=%s"></script>\n' % (slug, name, version)
        return head

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            return self._send(200, self.home(), "text/html")
        if LOT == "other":
            return self._send(404, "Not found")
        plugins = "/wp-content/plugins/"
        if url.path == "/wp-content/themes/litho/style.css":
            return self._send(200, "/*\nTheme Name: Litho\nAuthor: ThemeZaa\nVersion: " + LITHO + "\n*/\n", "text/css")
        if url.path == plugins + "wp-pipes/readme.txt":
            return self._send(200, "=== Plugin Name ===\n[WP Pipes](http://thimpress.com/pipes)\nStable tag: trunk\n\n== Changelog ==\n\n= " + PIPES + " =\n\n= 1.4.0 =\n")
        if url.path == plugins + "dc-woocommerce-multi-vendor/readme.txt":
            return self._send(200, readme("MultiVendorX - WooCommerce Multivendor Marketplace", MVX))
        if LOT in ("assets", "libs"):
            return self._send(404, "Not found")
        if url.path == plugins + "couponxxl-cpt/readme.txt":
            return self._send(200, readme("CouponXxL Custom Post Types", CPT))
        if url.path == plugins + "movie-booking/readme.txt":
            return self._send(200, readme("Movie Booking", MOVIE))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, Server)
