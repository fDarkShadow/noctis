#!/usr/bin/env python3
"""Shared mock of the lot 5116 WordPress plugins. LOT5116_MODE=vuln serves the affected readme files and the raw
order_id print view; anything else serves later readme versions and escapes it. LOT5116_CASE: noview (the print view
is not reachable), echo (catch-all that reflects without the plugin markup, no readme), assets (AIO Contact: no readme,
?ver= assets), libs (AIO Contact: only bundled libraries)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5116_MODE", "patched") == "vuln"
CASE = os.environ.get("LOT5116_CASE", "")

# slug: (readme title, affected Stable tag, later Stable tag)
PLUGINS = {
    "block-controller": ("Block Controller", "1.4.2", "1.4.4"),
    "awesome-shortcodes": ("Awesome Shortcodes", "1.7.2", "1.7.3"),
    "aio-contact": ("AIO Contact", "2.8.1", "2.8.2"),
    "ni-woocommerce-order-export": ("Ni WooCommerce Order Export", "3.1.6", "3.1.7"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        for slug, (title, old, new) in PLUGINS.items():
            if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
                if CASE == "echo" or (slug == "aio-contact" and CASE in ("assets", "libs")):
                    return self._send(404, "Not found")
                return self._send(200, "=== %s ===\r\nStable tag: %s\r\n" % (title, old if VULN else new), "text/plain")
        if url.path == "/" and CASE in ("assets", "libs"):
            base = "/wp-content/plugins/aio-contact/assets"
            version = PLUGINS["aio-contact"][1 if VULN else 2]
            own = "" if CASE == "libs" else '<script src="%s/js/frontend.js?ver=%s"></script>' % (base, version)
            return self._send(200, '<html>%s<script src="%s/libs/swiper/swiper.min.js?ver=2.0.3"></script></html>'
                              % (own, base))
        if url.path == "/wp-admin/admin-post.php" and "btn_print" in query:
            value = query.get("order_id", [""])[0]
            if CASE == "echo":
                return self._send(200, "You asked for " + value)
            if CASE == "noview":
                return self._send(200, "")
            if not VULN:
                value = html.escape(value)
            return self._send(200, "<html><head><title>Print</title><link rel='stylesheet' href='/wp-content/plugins/"
                              "ni-woocommerce-order-export/include/../assets/css/ni-order-export-style.css' /></head>"
                              "<body>\n\t\t\t\t%sNo Record Found</body></html>" % value)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
