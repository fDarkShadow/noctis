#!/usr/bin/env python3
"""Mock for CVE-2026-48873 (Montonio for WooCommerce): the montonio_connection WooCommerce API callback.

MONTONIO_MODE  vuln      callback without capability check: POST cancelled=true -> 302 to the settings page
               patched   403 (fixed plugin)
               other     a site without the plugin (WooCommerce answers 400 "-1")
MONTONIO_VERSION  version announced by the plugin readme.txt ("" = readme not served)
MONTONIO_PREFIX   optional directory WordPress lives under, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MONTONIO_MODE", "patched")
VERSION = os.environ.get("MONTONIO_VERSION", "")
PREFIX = os.environ.get("MONTONIO_PREFIX", "")
README = PREFIX + "/wp-content/plugins/montonio-for-woocommerce/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", location=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if VERSION and self.path == README:
            self._send(200, "=== Montonio for WooCommerce ===\nStable tag: %s\n\n== Changelog ==\n= %s =\n* Release.\n" % (VERSION, VERSION), "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != PREFIX + "/?wc-api=montonio_connection" or MODE == "other":
            self._send(400, "-1")
        elif MODE == "vuln" and body == b"cancelled=true":
            self._send(302, "", location="http://shop.example/wp-admin/admin.php?page=wc-settings&tab=checkout&section=wc_montonio_api&montonio_connect=cancelled")
        else:
            self._send(403, '<div class="wp-die-message">Sorry, you are not allowed to access this page.</div>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
