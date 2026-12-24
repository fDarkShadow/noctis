#!/usr/bin/env python3
"""WordPress mock for Affiliate Links, Booster for WooCommerce and the Puzzles theme.

LOT2440_PRODUCT: affiliatelinks | booster | puzzles
LOT2440_MODE: vuln | patched
LOT2440_VARIANT: "" | other (unrelated server that echoes every request) | subdir (install under /blog)
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT2440_PRODUCT", "affiliatelinks")
VULN = os.environ.get("LOT2440_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT2440_VARIANT", "")
ROOT = "/blog" if VARIANT == "subdir" else ""
EXPORT = ('<?xml version="1.0" encoding="UTF-8"?><affilate><links><target>https://example.com/</target>'
          "<title>mock link</title></links></affilate>")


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
        path = urlsplit(self.path).path
        if VARIANT == "other":
            self._send(200, "<html><title>Portal</title><body>" + self.path + "</body></html>")
        elif PRODUCT == "booster" and path == ROOT + "/wp-content/plugins/woocommerce-jetpack/readme.txt":
            version = "7.2.4" if VULN else "7.2.5"
            self._send(200, f"=== Booster for WooCommerce ===\nStable tag: {version}\n", "text/plain")
        elif PRODUCT == "puzzles" and path == ROOT + "/wp-content/themes/puzzles/style.css":
            version = "4.2.4" if VULN else "4.2.5"
            self._send(200, f"/*\nTheme Name: Puzzles\nVersion: {version}\n*/\n", "text/css")
        elif path == ROOT + "/":
            self._send(200, "<html><title>Blog</title></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode("latin1")
        if VARIANT == "other":
            self._send(200, "<html><body>" + body + "</body></html>")
            return
        form = parse_qs(body)
        if (PRODUCT == "affiliatelinks" and VULN and urlsplit(self.path).path == ROOT + "/"
                and "export_nonce" in form and form.get("export_file_type") == ["xml"]):
            self._send(200, EXPORT, "text/xml; charset=utf-8")
        else:
            self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
