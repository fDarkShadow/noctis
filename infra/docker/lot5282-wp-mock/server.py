#!/usr/bin/env python3
"""Mock for five WordPress plugin feeds. PRODUCT picks the plugin, LAB_MODE is vuln, patched or other.
Variants: NO_LINK=1 (WCML: no reviews in another language),
NO_PRODUCT=1 (WCML: the REST route answers with a page that lists no product), PREFIX=/blog (WordPress in a subdirectory)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import quote_plus, unquote_plus, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "wcml")
MODE = os.environ.get("LAB_MODE", "patched")
VULN = MODE == "vuln"
PREFIX = os.environ.get("PREFIX", "")

# slug, readme title, vulnerable release, fixed release
PLUGINS = {
    "wcml": ("woocommerce-multilingual", "WPML Multilingual & Multicurrency for WooCommerce", "5.3.7", "5.3.8"),
    "wpfhelper": ("wpcodefactory-helper", "WPFactory Helper", "1.7.0", "1.7.1"),
    "koko": ("koko-analytics", "Koko Analytics - Privacy-Friendly WordPress Analytics", "1.3.12", "1.3.13"),
    "wpsbc": ("wp-simple-booking-calendar", "WP Simple Booking Calendar", "2.0.10", "2.0.11"),
    "testmail": ("wp-test-email", "WP Test Email", "1.1.7", "1.1.8"),
}


def readme():
    slug, title, old, new = PLUGINS[PRODUCT]
    text = "=== %s ===\nStable tag: %s\n" % (title, old if VULN or PRODUCT == "testmail" else new)
    if PRODUCT == "testmail":  # later releases keep "Stable tag: 1.1.7" and only grow the changelog
        text += "\n== Changelog ==\n\n"
        if not VULN:
            text += "= 1.1.9 =\n* Security fixes.\n\n= 1.1.8 =\n* Security fixes.\n\n"
        text += "= 1.1.7 =\n* Older entry.\n"
    return PREFIX + "/wp-content/plugins/" + slug + "/readme.txt", text


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path, text = readme()
        if MODE != "other":
            if url.path == path:
                return self._send(200, text, "text/plain")
            if PRODUCT == "wcml" and url.query.startswith("rest_route=/wp/v2/product&"):
                if os.environ.get("NO_PRODUCT") == "1":
                    return self._send(200, "<h1>Home</h1>")
                return self._send(200, '[{"link":"http:\\/\\/shop.test\\/product\\/mug\\/"}]', "application/json")
            if PRODUCT == "wcml" and url.path == "/product/mug/":
                return self._product(url)
        self._send(404, "Not found")

    def _product(self, url):
        page = "<h1>Mug</h1>"
        if os.environ.get("NO_LINK") != "1":
            # add_query_arg: parameter names are decoded and kept as they are, values are encoded again
            pairs = []
            for item in filter(None, url.query.split("&")):
                name, _, value = item.partition("=")
                pairs.append(unquote_plus(name) + "=" + quote_plus(unquote_plus(value)))
            link = url.path + "?" + "&".join(pairs + ["clang=all"])
            if not VULN:
                link = escape(link)
            page += '<p><a id="lang-comments-link" href="%s" rel="nofollow">Show reviews in all languages</a></p>' % link
        self._send(200, page)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
