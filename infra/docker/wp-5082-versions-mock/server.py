#!/usr/bin/env python3
"""Version mock for five WordPress plugin XSS tests.

PRODUCT: the plugin served. MODE: vuln (last affected release), patched (first fixed one),
other (a readme of another plugin), libs (wp-timelines only: bundled library assets),
asset (wp-timelines only, no readme: the plugin's own stylesheet carries the version),
oldtitle (ws-form only: the title older releases used).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

PRODUCTS = {
    "bit-form": ("Contact Form by Bit Form: Multi Step Form", "readme.txt", "2.13.10", "2.13.11"),
    "secure-copy-content-protection": ("Secure Copy Content Protection and Content Locking", "README.txt", "4.2.3", "4.2.4"),
    "ws-form": ("WS Form LITE - Drag & Drop Contact Form Builder for WordPress", "readme.txt", "1.9.238", "1.9.244"),
    "share-this-image": ("Share This Image", "readme.txt", "2.01", "2.02"),
    "wp-timelines": ("WP Timeline - Vertical and Horizontal timeline plugin", "readme.txt", "3.6.7", "3.6.8"),
}
MODE = os.environ.get("MODE", "patched")
PRODUCT = os.environ.get("PRODUCT", "bit-form")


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

    def do_GET(self):
        name, readme, vuln, fixed = PRODUCTS[PRODUCT]
        version = fixed if MODE == "patched" else vuln
        if MODE in ("libs", "asset"):
            if self.path == "/":
                asset = "/wp-content/plugins/wp-timelines/js/swiper/swiper.min.js?ver=3.4.2"
                if MODE == "asset":
                    asset = "/wp-content/plugins/wp-timelines/css/style.css?ver=3.6.7"
                return self._send(200, '<html><script src="%s"></script></html>' % asset, "text/html")
        elif self.path == "/wp-content/plugins/%s/%s" % (PRODUCT, readme):
            if MODE == "other":
                name = "Another Plugin"
            elif MODE == "oldtitle":
                name, version = "WS Form - Drag & Drop Contact Form Builder", "1.8.11"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
