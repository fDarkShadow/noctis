#!/usr/bin/env python3
"""WordPress mock for the lot 144 feeds (CVE-2026-66605/66609/66611/66680).

LOT144_PRODUCT picks the plugin or theme, LOT144_MODE is vuln, patched or other
(another product served at the same paths). LOT144_NO_SWATCH=1 leaves the custom
attribute as a plain select.
"""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT144_MODE", "patched")
PRODUCT = os.environ.get("LOT144_PRODUCT", "swatchly")
VULN = MODE == "vuln"

PLUGINS = {
    # slug: (readme title, vulnerable version, fixed version)
    "swatchly": ("Swatchly – Product Variation Swatches for WooCommerce", "1.4.13", "1.4.14"),
    "locatoraid": ("Locatoraid Store Locator", "3.9.72", "3.9.73"),
    "paymob-for-woocommerce": ("Paymob for WooCommerce", "4.1.10", "4.1.11"),
}
SINK = "jQuery('.wrap').prepend('<div class=\"notice\"><p>'+urlParams.get('error-msg')+'</p></div>');\n"
FIXED = "var $p = jQuery('<p></p>').text(errorMsg);\n"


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
        path, query = url.path, parse_qs(url.query)
        if MODE == "other":
            if path.endswith(("readme.txt", "style.css")):
                return self._send(200, "=== Another Product ===\nTheme Name: Other\nVersion: 1.0\nStable tag: 1.0\n", "text/plain")
            return self._send(200, "<html><body>Welcome</body></html>")
        if PRODUCT == "thegem-elementor":
            version = "5.12.3" if VULN else "5.12.3.1"
            if path == "/wp-content/themes/thegem-elementor/style.css":
                return self._send(200, "/*\nTheme Name: TheGem (Elementor)\nVersion: %s\n*/\n" % version, "text/css")
            return self._send(404, "Not found")
        title, old, new = PLUGINS[PRODUCT]
        if path == "/wp-content/plugins/%s/readme.txt" % PRODUCT:
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, old if VULN else new), "text/plain")
        if PRODUCT == "paymob-for-woocommerce" and path == "/wp-content/plugins/paymob-for-woocommerce/assets/js/main.js":
            return self._send(200, SINK if VULN else FIXED, "application/javascript")
        if PRODUCT == "swatchly":
            if path == "/wp-json/wc/store/v1/products":
                return self._send(200, '[{"id":9,"permalink":"http:\\/\\/shop.example\\/product\\/sock\\/"}]', "application/json")
            if path == "/product/sock/":
                value = query.get("attribute_fabric", [""])[0]
                if not VULN or os.environ.get("LOT144_NO_SWATCH"):
                    value = escape(value, quote=True)
                return self._send(200, "<select name=\"attribute_fabric\"></select>"
                                  "<div class='swatchly-type-wrap' data-default_attr_value='%s'></div>" % value)
        if PRODUCT == "locatoraid" and path == "/" and query.get("hcs") == ["locatoraid"]:
            # The real plugin url-decodes the route twice.
            search = unquote(query.get("hca", [""])[0]).partition("search:search/")[2]
            found = VULN and "\\' OR " in search and "7331=7331 #" in search
            row = '{"id":"1","name":"Acme Store"}' if found else ""
            return self._send(200, '{"search":"x","results":[%s]}' % row, "application/json")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
