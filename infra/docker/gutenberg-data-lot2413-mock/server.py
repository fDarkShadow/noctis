#!/usr/bin/env python3
"""WordPress mock for the lot 2413 data exposure tests.

LOT_MODE: vuln, styled (vuln, newer WordPress), version (affected version, probes refused), patched, other (other plugins
in the same folders), catchall (answers every probe path the same way).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
STYLED = MODE == "styled"
if STYLED:
    MODE = "vuln"
PLUGINS = "/wp-content/plugins/"
# slug: (readme file, title, affected version, fixed version)
READMES = {
    "dc-woocommerce-multi-vendor": ("readme.txt", "MultiVendorX - WooCommerce Multivendor Marketplace Solutions", "4.2.22", "4.2.23"),
    "woocommerce-orders-customers-exporter": ("readme.txt", "WooCommerce Orders & Customers Exporter", "5.0", "5.1"),
    "otter-blocks": ("readme.txt", "Otter Blocks - Gutenberg Blocks, Page Builder", "3.1.0", "3.1.1"),
    "permalink-manager": ("README.txt", "Permalink Manager Lite", "2.5.1.3", "2.5.1.4"),
    "simple-job-board": ("readme.txt", "Simple Job Board", "2.13.7", "2.13.8"),
}
LOG = '{"mock_entry":"payout answer"}\r\n-------------------------------------\r\n'
FIELDS = '<body id="error-page"><div class="wp-die-message"><pre style="display:block">Array\n(\n)\n</pre></div></body>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        route = query.get("rest_route", [""])[0] or (path[8:] if path.startswith("/wp-json") else "")

        if MODE == "catchall":
            if "/log/" in path:
                return self._send(200, LOG)
            if path == "/wp-admin/post.php":
                return self._send(200, FIELDS, "text/html")
            if route:
                return self._send(200, '"999999999"', "application/json")

        if path.startswith(PLUGINS):
            slug, _, name = path[len(PLUGINS):].partition("/")
            if slug not in READMES:
                return self._send(404, "Not found")
            readme, title, affected, fixed = READMES[slug]
            if name == readme:
                if MODE == "other":
                    title = "Another Plugin"
                version = fixed if MODE in ("patched", "catchall") else affected
                return self._send(200, f"=== {title} ===\nStable tag: {version}\n")
            if slug == "dc-woocommerce-multi-vendor" and name == "log/product_vendor.log" and MODE != "other":
                body = LOG if MODE == "vuln" else ""
                if body and self.headers.get("Range") == "bytes=-39":
                    return self._send(206, body[-39:])
                return self._send(200, body)
            return self._send(404, "Not found")

        if path == "/wp-admin/post.php":
            if MODE == "vuln" and "debug_custom_fields" in query:
                # WordPress up to 6.9 strips the style attribute of the dump; 7.x keeps it
                page = FIELDS if STYLED else FIELDS.replace(' style="display:block"', "")
                return self._send(500, page, "text/html; charset=UTF-8")
            return self._send(302, "", headers=(("Location", "/wp-login.php"),))

        if route == "/otter/v1/dynamic/preview" and MODE != "other":
            if MODE == "vuln":
                return self._send(200, f'"{query.get("context", [""])[0]}"', "application/json")
            return self._send(401, '{"code":"rest_forbidden","data":{"status":401}}', "application/json")

        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
