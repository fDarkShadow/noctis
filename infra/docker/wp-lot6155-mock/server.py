#!/usr/bin/env python3
"""Mock of five WordPress plugins (PRODUCT): sccp, getnet, areas, sku, primer.

LOT6155_MODE=vuln serves an affected release, patched a fixed one. PREFIX installs WordPress in a
subdirectory. MODE=other is another product answering every plugin path. Getnet only: VIEW=blocked
refuses the plugin PHP file, VIEW=escaped escapes the parameter, VIEW=noreadme hides the readme.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6155_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
PREFIX = os.environ.get("PREFIX", "")
OTHER = os.environ.get("MODE") == "other"
VIEW = os.environ.get("VIEW", "")

# slug, readme file name, readme title, affected release, fixed release
PLUGINS = {
    "sccp": ("secure-copy-content-protection", "README.txt",
             "=== Secure Copy Content Protection and Content Locking===", "4.4.3", "4.4.4"),
    "getnet": ("wc-checkout-getnet", "readme.txt",
               "===  Plugin Oficial - Getnet para WooCommerce ===", "1.7.3", "1.8.1"),
    "areas": ("wp-access-areas", "README.txt", "=== WordPress Access Areas ===", "1.5.19", "1.5.20"),
    "sku": ("sku-for-woocommerce", "readme.txt", "=== SKU Generator for WooCommerce ===", "1.6.2", "1.6.3"),
    "primer": ("primer-mydata", "README.txt", "\ufeff=== Primer MyData for Woocommerce ===", "4.2.3", "4.2.4"),
}
PARTIAL = "/wp-content/plugins/wc-checkout-getnet/views/partials/settings/privacy-policy.php"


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
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        page = parse_qs(url.query).get("page", [""])[0]
        if OTHER:
            # Another product: its own readme on every plugin path, and a script echoing the parameter.
            if re.fullmatch(r"/wp-content/plugins/[^/]+/(readme|README)\.txt", path):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            if path.endswith(".php"):
                return self._send(200, '<input id="activepost" value="%s" />' % page)
            return self._send(404, "Not found")
        slug, readme, title, old, new = PLUGINS[PRODUCT]
        if VIEW != "noreadme" and path == "/wp-content/plugins/%s/%s" % (slug, readme):
            body = "%s\nContributors: author\nStable tag: %s\n" % (title, old if VULN else new)
            return self._send(200, body, "text/plain")
        # The partial was removed after 1.7.3.
        if PRODUCT == "getnet" and VULN and path == PARTIAL:
            if VIEW == "blocked":
                return self._send(403, "Forbidden")
            value = html.escape(page) if VIEW == "escaped" else page
            return self._send(200, '<div class="gnt-policy-privacy hide "><input type="hidden" '
                              'name="activepost" id="activepost" value="%s" /></div>' % value)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
