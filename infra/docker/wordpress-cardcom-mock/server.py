#!/usr/bin/env python3
"""WooCommerce store with the CardCom gateway: the callback URL and the plugin readme.

CC_MODE     "vuln" (the callback runs without an order key), "patched" (403),
            "other" (a site that answers 200 without the gateway's header)
CC_VERSION  stable tag in the readme; CC_TITLE its title line
CC_PREFIX   directory the site lives in
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CC_MODE", "patched")
VERSION = os.environ.get("CC_VERSION", "3.5.1.1")
TITLE = os.environ.get("CC_TITLE", "CardCom Payment Gateway")
PREFIX = os.environ.get("CC_PREFIX", "")
README = "/wp-content/plugins/woo-cardcom-payment-gateway/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == PREFIX + README:
            self._send(200, "=== %s ===\nContributors: vendor\nStable tag: %s\n" % (TITLE, VERSION))
            return
        args = parse_qs(url.query)
        if (url.path == PREFIX + "/" and args.get("wc-api") == ["WC_Gateway_Cardcom"]
                and args.get("cardcomListener") == ["cardcom_cancel"] and args.get("order_id") == ["0"]):
            if MODE == "vuln":
                self._send(200, "-1", [("User-Agent", "Cardcom")])
            elif MODE == "patched":
                self._send(403, "Invalid request.")
            else:
                self._send(200, "-1")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
