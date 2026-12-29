#!/usr/bin/env python3
# Mock for the cross-site scripting tests of Simple LDAP Login (CVE-2024-8715), XT Ajax Add To Cart for WooCommerce
# (CVE-2024-8716), DearFlip (CVE-2024-8717), Gravity Forms Toolbar (CVE-2024-8718) and Flexmls IDX (CVE-2024-8719).
# MOCK_PRODUCT is the plugin slug; MOCK_MODE: vuln, patched or other (a catch-all application).
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "flexmls-idx")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
NO_WIDGET = os.environ.get("MOCK_NO_WIDGET", "")
VERSION = os.environ.get("MOCK_VERSION", "")  # overrides the readme version (CVE-2025-5314)

# slug: (readme title, vulnerable version, patched version). Gravity Forms Toolbar has no fixed release: its
# patched number stands for a later one.
PLUGINS = {
    'simple-ldap-login': ('Plugin Name ===\r\n\r\nSimple LDAP Login', '1.6.0', '2.0.1'),
    'xt-woo-ajax-add-to-cart': ('XT Ajax Add To Cart for WooCommerce', '1.1.2', '1.1.3'),
    '3d-flipbook-dflip-lite': ('Dear Flipbook - PDF Flipbook, 3D Flipbook, PDF embed, PDF viewer', '2.3.32', '2.3.52'),
    'gravity-forms-toolbar': ('Gravity Forms Toolbar', '1.7.0', '1.8.0'),
    "flexmls-idx": ("Flexmls\u00ae IDX Plugin", "3.14.22", "3.14.23"),
}


def widget(query):
    """The min/max row of the Flexmls search widget: raw when vulnerable, numbers only when fixed."""
    rows = ""
    for name in ("MinBeds", "MaxBeds"):
        value = query.get(name, "")
        if MODE == "vuln":
            value = value.replace('"', '\\"')  # WordPress magic quotes
        elif not value.isdigit():
            value = ""
        rows += f"<input type='text' class='text' value=\"{value}\" name=\"{name}\" />"
    return f"<div class=\"flexmls_connect__search\"><form action='search'>{rows}</form></div>"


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
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        if MODE == "other":
            # Every path answers, nothing from the request comes back as markup.
            return self._send(200, "<html><title>Welcome</title><body>" + html.escape(self.path) + "</body></html>")
        if not url.path.startswith(PREFIX):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        title, vulnerable, fixed = PLUGINS[PRODUCT]
        readme = "README.txt" if PRODUCT == "flexmls-idx" else "readme.txt"
        if path == f"/wp-content/plugins/{PRODUCT}/{readme}":
            version = VERSION or (vulnerable if MODE == "vuln" else fixed)
            return self._send(200, f"=== {title} ===\r\nStable tag: {version}\r\n", "text/plain")
        if PRODUCT == "flexmls-idx":
            if query.get("rest_route") == "/wp/v2/pages":
                host = self.headers.get("Host", "")
                pages = [] if NO_WIDGET else [{"link": f"http://{host}{PREFIX}/?page_id=6"}]
                return self._send(200, json.dumps(pages, separators=(",", ":")).replace("/", "\\/"), "application/json")
            if path == "/" and query.get("page_id") == "6" and not NO_WIDGET:
                return self._send(200, "<html><title>Search</title><body>" + widget(query) + "</body></html>")
            if path == "/":
                return self._send(200, "<html><title>Home</title><body>Welcome</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
