#!/usr/bin/env python3
"""ELEX HelpDesk, WP Statistics, WP Customer Reviews, Karazal and ListingHub mock."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6022_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT6022_PRODUCT", "other")

# product -> (slug, readme title, vulnerable release, fixed release)
READMES = {
    "elex": ("elex-helpdesk-customer-support-ticket-system",
             "ELEX WordPress HelpDesk & Customer Ticketing System", "3.3.4", "3.3.5"),
    "wpstats": ("wp-statistics", "WP Statistics", "14.15.4", "14.15.5"),
    "wpcr": ("wp-customer-reviews", "WP Customer Reviews", "3.7.5", "3.7.6"),
    "listinghub": ("listinghub", "ListingHub", "1.2.6", "1.2.7"),
}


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
        readme = READMES.get(PRODUCT)
        if readme and url.path == f"/wp-content/plugins/{readme[0]}/readme.txt":
            version = readme[2] if VULN else readme[3]
            self._send(200, f"=== {readme[1]} ===\nStable tag: {version}\n", "text/plain")
        elif PRODUCT == "karazal" and url.path in ("/", "/karazal/kas/login.jsp"):
            self._send(200, self.karazal(url.query))
        elif PRODUCT == "echo":
            # catch-all that reflects the request unescaped but is not the product
            self._send(200, f"<html><title>Error</title>{parse_qs(url.query)} {url.path}</html>")
        else:
            self._send(404, "Not found")

    def karazal(self, query):
        lang = parse_qs(query).get("lang", ["fr"])[0]
        if not VULN:
            lang = html.escape(lang)
        return (f'<html lang="{lang}"><head><title>Karaz Runtime - Login</title></head>'
                '<body><form action="/karazal/kas/login.jsp"></form></body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
