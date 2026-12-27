#!/usr/bin/env python3
"""WordPress with one of the lot 5348 plugins (CVE-2024-1688/1718/1732/1733/1769).

MOCK_PRODUCT: totalsales | cielo | shark | replacer | twittercards.
MOCK_VARIANT: other (plugin absent), catchall (every request gets the same positive-looking answer),
waf (shark: admin-ajax refused), inactive (files left, hooks not loaded), home (twittercards: no readme, version only in the home page).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
VARIANT = os.environ.get("MOCK_VARIANT", "")

NOTICE = ('{"html":"<p class=\\"awts-no-sales-overview\\">Currently, there is no sale for this month<\\/p>",'
          '"type":"error"}')
MISSING = '{"message":"Oops Something is missing","status":false}'
FAILURE = "<html><body><p>Cielo Request Failure</p></body></html>"
CATCHALL = {"totalsales": NOTICE, "cielo": FAILURE, "shark": "12", "replacer": MISSING,
            "twittercards": "<html><body>OK</body></html>"}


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
        if VARIANT == "catchall":
            return self._send(200, CATCHALL.get(PRODUCT, ""))
        path = urlsplit(self.path).path
        present = VARIANT != "other"
        if present and PRODUCT == "shark" and path == "/wp-content/plugins/wooshark-aliexpress-importer/readme.txt":
            return self._send(200, "=== Sharkdropship Dropshipping & Affiliate for AliExpress ===\nStable tag: %s\n"
                              % ("2.2.3" if VULN else "2.2.5"), "text/plain")
        version = "14" if VULN else "14.1.0"
        if present and PRODUCT == "twittercards":
            if path == "/wp-content/plugins/jm-twitter-cards/readme.txt" and VARIANT != "home":
                return self._send(200, "=== JM Twitter Cards ===\nStable tag: %s\n" % version, "text/plain")
            if path == "/":
                return self._send(200, "<html><head><!--||  JM Twitter Cards by jmau111 v%s  ||--></head></html>"
                                  % version)
        if path == "/":
            return self._send(200, "<html><head><title>Blog</title></head></html>")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if VARIANT == "catchall":
            return self._send(200, CATCHALL.get(PRODUCT, ""))
        url = urlsplit(self.path)
        present = VARIANT != "other"
        callback = parse_qs(url.query).get("wc-api", [""])[0]
        if url.path == "/" and callback:
            # Every published release of the Cielo plugin is affected: the patched host has it removed.
            if present and VULN and PRODUCT == "cielo" and callback == "WC_Checkout_Cielo_Gateway":
                return self._send(500, FAILURE)
            return self._send(400, "-1")
        if url.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        action = form.get("action", [""])[0]
        if VARIANT == "waf":
            return self._send(403, "Forbidden")
        if present and VULN and VARIANT != "inactive":
            if PRODUCT == "totalsales" and action == "get_orders_archive":
                return self._send(200, NOTICE, "application/json")
            if PRODUCT == "replacer" and action == "word_replacer_ultra_action":
                return self._send(200, MISSING, "application/json")
            if PRODUCT == "shark" and action == "getProductsCount":
                return self._send(200, "12", "application/json")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
