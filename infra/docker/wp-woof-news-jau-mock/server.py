#!/usr/bin/env python3
"""WordPress mock for the HUSKY (CVE-2024-6457), News Element (CVE-2024-6459) and JSON API User
(CVE-2024-6624) feeds. MOCK_APP picks the plugin, MOCK_CASE the behaviour; MOCK_PREFIX serves the site
from a subdirectory."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_LOT4055_MODE", "patched") == "vuln"
APP = os.environ.get("MOCK_APP", "husky")
CASE = os.environ.get("MOCK_CASE") or ("vuln" if VULN else "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
NONCE = "a1b2c3d4e5"

README = {
    "husky": ("woocommerce-products-filter", "HUSKY - Products Filter Professional for WooCommerce", "1.3.6", "1.3.6.1"),
    "news": ("news-element", "News Element Elementor Blog Magazine", "1.0.5", "1.0.6"),
    "jau": ("json-api-user", "JSON API User", "3.9.3", "3.9.4"),
}
SLUG, TITLE, OLD, NEW = README[APP]
VERSION = NEW if CASE == "patched" else OLD
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links</title></head>\n<body></body>\n</opml>\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _split(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return None, {}
        return url.path[len(PREFIX):], parse_qs(url.query)

    def do_GET(self):
        path, query = self._split()
        if path is None:
            return self._send(404, "Not found")
        if path == f"/wp-content/plugins/{SLUG}/readme.txt" and CASE != "catchall":
            return self._send(200, f"=== {TITLE} ===\nContributors: noctis\nStable tag: {VERSION}\n", "text/plain")
        if APP == "jau" and path == "/" and query.get("json") == ["user/info"]:
            if CASE == "off":
                return self._send(404, '{"status":"error","error":"Unknown method \'user\'."}', "application/json")
            return self._send(200, f'{{"status":"ok","version":"{VERSION}","php":"8.1.2"}}', "application/json")
        if APP == "jau" and path == "/" and query.get("json") == ["user/register"]:
            if CASE == "off":
                return self._send(404, '{"status":"error","error":"Unknown method \'user\'."}', "application/json")
            error = ("User registration is disabled. Please enable it in Settings > Gereral." if CASE == "closed"
                     else "You must include 'username' var in your request. ")
            return self._send(404, json.dumps({"status": "error", "error": error}, separators=(",", ":")), "application/json")
        if APP == "husky" and path == "/" and query.get("post_type") == ["product"]:
            return self._products(query.get("woof_author", [""])[0])
        if APP == "news" and path == "/":
            nonce = ""
            if CASE == "vuln_nonce":
                nonce = f'<script>var newselement = {{"ajaxurl":"/wp-admin/admin-ajax.php","nonce":"{NONCE}"}};</script>'
            return self._send(200, f'<html><head><link href="/wp-content/plugins/news-element/assets/css/app.css">'
                                   f"</head><body>{nonce}</body></html>")
        return self._send(404, "Not found")

    def _products(self, author):
        # The vulnerable plugin appends woof_author to "post_author=<value>"; a fixed one casts it to an integer.
        if CASE in ("vuln", "subdir"):
            listed = author.endswith("OR 1=1")
        elif CASE == "ignores":
            listed = True
        else:
            listed = False
        item = '<li class="product type-product post-12"><h2>Lab product</h2></li>' if listed else "<p>No products</p>"
        return self._send(200, f"<html><body><ul>{item}</ul></body></html>")

    def do_POST(self):
        path, _ = self._split()
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
        if APP != "news" or path != "/wp-admin/admin-ajax.php" or form.get("action") != ["khobish_filter_tax"]:
            return self._send(400, "0")
        template = form.get("xlxtra_data[template]", [""])[0]
        if CASE == "catchall":
            return self._send(200, json.dumps({"xl_fn_data": OPML}), "application/json")
        if CASE == "patched" or (CASE == "vuln_nonce" and form.get("nonce") != [NONCE]):
            return self._send(200, "")
        if template == "../../../../../wp-links-opml" and CASE != "version_only":
            return self._send(200, json.dumps({"xl_fn_data": OPML}), "application/json")
        return self._send(500, "<p>There has been a critical error on this website.</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
