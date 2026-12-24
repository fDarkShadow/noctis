#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("UAP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        version = "1.5.3" if MODE == "patched" else "1.5.2"
        readme = "/wp-content/plugins/ultimate-woocommerce-auction-pro/readme.txt"
        if path == readme and MODE not in ("asset", "libs", "newer"):
            name = "Some Other Plugin" if MODE == "other" else "Ultimate WooCommerce Auction Pro"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        if path == "/":
            base = "/wp-content/plugins/ultimate-woocommerce-auction-pro/assets/"
            page = '<html><script src="%sjs/jquery.countdown.min.js?ver=1.0.0"></script>' % base
            page += '<script src="%sjs/select2.min.js?ver=1.0.2"></script>' % base
            if MODE == "newer":
                page += '<script src="%sjs/uwa-datepicker.js?ver=1.0"></script>' % base
                page += '<link rel="stylesheet" href="%scss/uwa-front.css?ver=2.4.5">' % base
            if MODE == "asset":
                page += '<link rel="stylesheet" href="%scss/uwa-front.css?ver=1.5.2">' % base
            return self._send(200, page + "</html>", "text/html")
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
