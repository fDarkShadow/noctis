#!/usr/bin/env python3
"""WordPress with TC Ecommerce: the Mobile Checkout page (vuln 1.3.4, patched 1.4.0).

Modes: vuln, patched, version (1.3.4 readme, no checkout page), reflect (every page echoes the query string),
other (readme of another plugin)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("TCECOMMERCE_MODE", "patched")
PAYLOAD = "0 UNION SELECT 1,CONCAT(0x7b2270726f6475637473223a5b5d2c226f6e655f70616765223a226e71,1337*3,0x227d),3"
README = "=== Themes Coder - Create Android & iOS Apps For Your Woocommerce Site ===\nStable tag: {}\n"
FORM = (
    '<!doctype html><html><head><title>Mobile Checkout</title></head><body><div style="display:none;">\n'
    '<form name="checkout" id="my_chckout" method="post" class="checkout woocommerce-checkout" '
    'action="http://shop.example/checkout/?mob=true&one_page={}&platform=" enctype="multipart/form-data">\n'
    "</form></div></body></html>"
)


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
        query = parse_qs(url.query)
        if MODE == "reflect":
            return self._send(200, "<html><body>" + escape(unquote(self.path)) + "</body></html>")
        if url.path == "/wp-content/plugins/tc-ecommerce/readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            return self._send(200, README.format("1.4.0" if MODE == "patched" else "1.3.4"), "text/plain")
        if url.path == "/" and query.get("pagename") == ["mobile-checkout"] and MODE in ("vuln", "patched"):
            oid = query.get("order_id", [""])[0]
            # 1.4.0 casts order_id to an integer: row 0 does not exist and the page stays empty
            if MODE == "vuln" and oid == PAYLOAD:
                return self._send(200, FORM.format("nq4011"))
            return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
