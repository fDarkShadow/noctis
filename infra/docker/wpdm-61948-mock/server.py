#!/usr/bin/env python3
""""""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
import re
import time

from mocklib import serve

MODE = os.environ.get("WPDM_MODE", "patched")


def readme(title, version):
    return ("=== " + title + " ===\nContributors: noctis\nStable tag: " + version
            + "\n\n== Changelog ==\n\n= " + version + " =\n* Update\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/wpdm-premium-packages/readme.txt" and MODE != "noreadme":
            if MODE == "other":
                self._send(200, readme("Download Manager", "3.3.0"), "text/plain")
            else:
                title = "Premium Packages - Sell Digital Products Securely"
                self._send(200, readme(title, "7.0.0" if MODE == "patched" else "6.2.0"), "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        query = parse_qs(urlsplit(self.path).query)
        if query.get("rest_route") != ["/wpdmpp/v1/cart/coupon"] or MODE in ("noroute", "other"):
            self._send(404, "Not found")
            return
        found = re.search(r"' AND \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)", form.get("code", [""])[0])
        if found and MODE in ("vuln", "noreadme"):
            time.sleep(int(found.group(1)))
        message = "Coupon not found" if MODE == "patched" else "Invalid or expired coupon code."
        self._send(400, '{"success":false,"message":"' + message + '"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
