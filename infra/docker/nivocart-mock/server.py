#!/usr/bin/env python3
"""NivoCart account/order/download (CVE-2026-111277).

NIVO_MODE: vuln (invoice template without login), patched (redirect to login), catchall (invoice page on every
URL), other (200 page without the invoice template). NIVO_PREFIX: store path.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NIVO_MODE", "patched")
PREFIX = os.environ.get("NIVO_PREFIX", "")
INVOICE = ('<html><head><title>Order History</title></head><body><div class="documents"><h1></h1>'
           '<table class="store"><tr><td class="top-left"></td></tr></table><table class="address"></table></div></body></html>')
LOGIN = '<html><head><title>Account Login</title></head><body><form id="login"></form></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, location=None):
        data = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, INVOICE)
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("route", [""])[0]
        if url.path != PREFIX + "/index.php":
            return self._send(404, "Not found")
        if route == "account/login":
            return self._send(200, LOGIN)
        if route == "account/order/download" and MODE == "vuln":
            return self._send(200, INVOICE)
        if route.startswith("account/order"):
            return self._send(302, "", "http://store.invalid" + PREFIX + "/index.php?route=account/login")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
