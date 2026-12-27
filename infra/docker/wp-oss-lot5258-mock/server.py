#!/usr/bin/env python3
"""Mock for CVE-2024-3579, -3615, -3681 and -3731 (LOT_PRODUCT picks the product)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_LOT5258_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
# "other": another product; "assets": no readme, only the plugin's own script on the home page;
# "libs": no readme, only a bundled library; "echo": every page repeats the request elsewhere
VARIANT = os.environ.get("LOT_VARIANT", "")

PLUGINS = {
    # product: (slug, readme title, vulnerable, fixed)
    "mlf": ("media-library-plus", "Media Library Folders", "8.2.0", "8.2.1"),
    "reviews": ("customer-reviews-woocommerce", "Customer Reviews for WooCommerce", "5.47.0", "5.48.0"),
    "maps": ("interactive-world-maps", "Interactive World Maps", "2.4.14", "2.5"),
}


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
        query = parse_qs(url.query)
        if VARIANT == "echo":
            return self._send(200, "<html><head><title>Online Shopping</title></head><body><p>"
                                   f"{''.join(v[0] for v in query.values())}</p></body></html>")
        if PRODUCT == "oss":
            if VARIANT == "other" or url.path != "/products.php":
                return self._send(404, "Not found")
            cat = query.get("cat_id", [""])[0]
            if not VULN:
                cat = html.escape(cat, quote=True)
            return self._send(200, "<html><head><title>Online Shopping</title></head><body>"
                                   f'<div id="get_product" cid={cat}></div>'
                                   f'<ul class="store-pagination" id="pageno" cid={cat}></ul></body></html>')
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, title, vuln, fixed = PLUGINS[PRODUCT]
        version = vuln if VULN else fixed
        if url.path == f"/wp-content/plugins/{slug}/readme.txt" and VARIANT not in ("assets", "libs"):
            if VARIANT == "other":
                title, version = "Some Other Plugin", "1.0"
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n\nDescription.\n", "text/plain")
        if url.path == "/" and VARIANT in ("assets", "libs"):
            asset = (f"/wp-content/plugins/{slug}/js/jquery.tooltipster.min.js?ver=2.1" if VARIANT == "libs"
                     else f"/wp-content/plugins/{slug}/map.css?ver={version}")
            return self._send(200, f'<html><head><link href="{asset}"></head></html>')
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
