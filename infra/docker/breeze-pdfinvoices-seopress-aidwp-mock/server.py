#!/usr/bin/env python3
"""WordPress mock for the Breeze, PDF Invoices & Packing Slips, AidWP and SEOPress tests.

MOCK_PRODUCT: breeze | pdfinv | aidwp | seopress.
LOT5405_MODE: vuln | patched.
MOCK_MODE: (empty) | subdir (WordPress under /wordpress) | other (catch-all site that is not the plugin)
           | noprobe (only the readme answers as the plugin) | errors (PHP errors shown to everyone)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5405_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "breeze")
MODE = os.environ.get("MOCK_MODE", "")
PREFIX = "/wordpress" if MODE == "subdir" else ""

# plugin directory, readme title, last vulnerable version, first fixed version
PLUGINS = {
    "breeze": ("breeze", "Breeze - WordPress Cache Plugin", "2.1.14", "2.1.15"),
    "pdfinv": ("woocommerce-pdf-invoices-packing-slips", "PDF Invoices & Packing Slips for WooCommerce", "3.8.6", "3.8.7"),
    "aidwp": ("wp-stripe-donation", "Accept Stripe Donation and Payments - AidWP", "3.2.3", "3.2.4"),
    "seopress": ("wp-seopress", "SEOPress - On-site SEO", "8.1.1", "8.2"),
}
CRITICAL = "<p>There has been a critical error on this website.</p>"
TRACE = ("<br />\n<b>Fatal error</b>:  Uncaught TypeError: explode(): Argument #2 ($string) must be of type string, "
         "array given in /var/www/html/wp-content/plugins/woocommerce-pdf-invoices-packing-slips/includes/"
         "class-wcpdf-main.php:438\nStack trace:\n#0 {main}\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj):
        # PHP escapes slashes in JSON
        self._send(code, json.dumps(obj, separators=(",", ":")).replace("/", "\\/"), "application/json; charset=UTF-8")

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<html><body>Welcome. Nothing to see.</body></html>")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        slug, title, old, new = PLUGINS[PRODUCT]
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            ver = old if VULN else new
            return self._send(200, f"=== {title} ===\nStable tag: {ver}\n\n== Changelog ==\n\n= {ver} =\n* Fix\n", "text/plain")
        if MODE == "noprobe":
            return self._send(403, "Forbidden")
        query = parse_qs(url.query)
        if path == "/wp-admin/admin-ajax.php":
            return self._ajax(query)
        route = query.get("rest_route", [""])[0]
        if PRODUCT == "seopress" and route == "/wp/v2/posts":
            return self._json(200, [{"id": 7}])
        if PRODUCT == "seopress" and route == "/wp/v2/pages":
            return self._json(200, [{"id": 2}])
        if PRODUCT == "seopress" and route in ("/seopress/v1/posts/7/title-description-metas",
                                               "/seopress/v1/posts/2/title-description-metas"):
            if VULN:
                return self._json(200, {"title": "", "description": ""})
            return self._json(401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.",
                                    "data": {"status": 401}})
        return self._send(404, "Not found")

    def _ajax(self, query):
        action = query.get("action", [""])[0]
        if PRODUCT == "aidwp" and action == "wpsd_get_image":
            if VULN:
                return self._json(200, {"success": True, "data": {"image": ""}})
            return self._send(200, "")
        if PRODUCT == "pdfinv" and action == "generate_wpo_wcpdf" and "order_ids[]" in query:
            shown = MODE == "errors" or (VULN and "debug" in query)
            return self._send(500, (TRACE if shown else "") + CRITICAL)
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
