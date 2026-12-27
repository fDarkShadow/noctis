#!/usr/bin/env python3
"""WordPress mock for CVE-2024-8803, -8850, -8870, -8871 and -8872 (MOCK_PRODUCT picks the plugin)."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_LOT5290_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# mc4wp only. "noform": readme but no form; "noreadme": form but no readme;
# "themeecho": the theme echoes the URL raw outside the form
SOURCE = os.environ.get("MOCK_SOURCE", "")

PLUGINS = {
    # product: (slug, readme title, vulnerable, fixed)
    "noindex": ("bulk-noindex-nofollow-toolkit-by-mad-fish", "Bulk NoIndex & NoFollow Toolkit", "2.15", "2.16"),
    "mc4wp": ("mailchimp-for-wp", "MC4WP: Mailchimp for WordPress", "4.9.16", "4.9.17"),
    "optincat": ("mailchimp-wp", "Forms for Mailchimp by Optin Cat - Grow Your MailChimp List", "2.5.7", "2.5.8"),
    "ept": ("easy-pricing-tables", "Pricing Tables WordPress Plugin - Easy Pricing Tables", "3.2.5", "3.2.6"),
    "storehours": ("order-hours-scheduler-for-woocommerce", "Store Hours for WooCommerce", "4.3.20", "4.3.22"),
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
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, title, vuln, fixed = PLUGINS[PRODUCT]
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == f"/wp-content/plugins/{slug}/readme.txt" and SOURCE != "noreadme":
            return self._send(200, f"\ufeff=== {title} ===\nContributors: author\n"
                                   f"Stable tag: {vuln if VULN else fixed}\n\nPlugin readme.\n", "text/plain")
        if PRODUCT != "mc4wp":
            return self._send(404, "Not found")
        host = self.headers.get("Host", "localhost")
        if "rest_route" in query:
            links = []
            if query["rest_route"][0] == "/wp/v2/pages" and SOURCE != "noform":
                links.append({"link": f"http://{host}/?page_id=5"})
            return self._send(200, json.dumps(links, separators=(",", ":")).replace("/", "\\/"), "application/json")
        page = "<html><body>Blog"
        if query.get("page_id") == ["5"] and SOURCE != "noform":
            email = query.get("EMAIL", [""])[0].replace('"', '\\"')
            if not VULN:
                email = html.escape(email)
            if SOURCE == "themeecho":
                page += "<p>You searched for " + query.get("EMAIL", [""])[0] + "</p>"
            page += ('<form id="mc4wp-form-1" class="mc4wp-form mc4wp-form-4" method="post">'
                     f'<input type="email" name="EMAIL" value="{email}" required /></form>')
        self._send(200, page + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
