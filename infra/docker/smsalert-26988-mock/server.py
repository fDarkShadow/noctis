#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: 3.7.8; patched: 3.7.9; asset: 3.7.8 without readme; libs: only a bundled library version; other: no plugin.
MODE = os.environ.get("SMSALERT_MODE", "patched")
VERSION = "3.7.9" if MODE == "patched" else "3.7.8"
README = "=== SMS Alert Order Notifications - WooCommerce ===\nStable tag: %s\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            return self._send(404, "Not found")
        if MODE in ("vuln", "patched") and url.path == "/wp-content/plugins/sms-alert/readme.txt":
            return self._send(200, README % VERSION, "text/plain")
        if url.path == "/":
            asset = "js/intlTelInput-jquery.min.js" if MODE == "libs" else "js/otp-sms.min.js"
            return self._send(200, '<script src="/wp-content/plugins/sms-alert/%s?ver=%s"></script>' % (asset, VERSION))

        self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
