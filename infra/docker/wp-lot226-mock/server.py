#!/usr/bin/env python3
"""Mock of four WordPress plugins (CVE-2026-107630, -110305, -116851, -39734).

LOT226_MODE: vuln, patched (fixed code and newer versions), nowoo (vulnerable Email Templates
without WooCommerce: the preview does not render), other (a site without these plugins)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT226_MODE", "patched")
NONCE = "a1b2c3d4e5"
# slug: (readme title, last affected version, fixed version)
PLUGINS = {
    "acf-extended": ("Advanced Custom Fields: Extended", "0.9.2.7", "0.9.2.8"),
    "ecommerce-product-catalog": ("eCommerce Product Catalog", "3.6.5", "3.6.6"),
    "wp-easy-pay": (" WP Easy Pay - Payment and Donation Form Builder for Square", "4.5.4", "4.5.5"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            if url.path == "/":
                return self._send(200, "<html><body>Another site</body></html>")
            return self._send(404, "Not found")
        for slug, (title, affected, fixed) in PLUGINS.items():
            if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
                version = fixed if MODE == "patched" else affected
                return self._send(200, "=== %s ===\r\nContributors: x\r\nStable tag: %s\r\n" % (title, version),
                                  "text/plain")
        if url.path == "/wp-admin/admin-post.php" and query.get("page") == ["email-template"]:
            if MODE == "patched":
                return self._send(200)
            target = ("/wp-admin/customize.php?url=x&mailtpl_display=true&email_type=wordpress_standard_email"
                      "&_wpnonce=%s&is_woo_mail=false" % NONCE)
            return self._send(302, headers=[("Location", target)])
        if url.path == "/" and query.get("mailtpl-woomail-preview") == ["1"]:
            if MODE == "vuln":  # like the plugin, the sample order renders with or without the nonce
                return self._send(200, "<html><head><title>Email Composer</title></head><body>"
                                       "Sherlock Holmes<br>221B Baker Street</body></html>")
            return self._send(200, "<html><body>Home</body></html>")
        if url.path == "/":
            return self._send(200, "<html><body>WordPress</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
