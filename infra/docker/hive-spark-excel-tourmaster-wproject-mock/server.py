#!/usr/bin/env python3
"""WordPress readme / style.css mock for the version tests of CVE-2025-32666, 32670, 32674, 32923 and 39365.

MOCK_PRODUCT picks the product, MOCK_MODE is vuln, patched or other (another product at the same
path), MOCK_PREFIX serves a WordPress installed in a subdirectory.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCTS = {
    "hive": ("/wp-content/plugins/hive-support/readme.txt", "Hive Support", "1.2.5", "1.2.6"),
    "spark": ("/wp-content/plugins/spark-gf-failed-submissions/README.txt", "Spark GF Failed Submissions", "1.3.5", "1.3.6"),
    "excel": ("/wp-content/plugins/webd-woocommerce-product-excel-importer-bulk-edit/readme.txt", "Product Excel Import Export & Bulk Edit for WooCommerce", "4.7", "4.8"),
    "tour": ("/wp-content/plugins/tourmaster/readme.txt", "TourMaster", "5.4.0", "5.4.1"),
    "wproject": ("/wp-content/themes/wproject/style.css", "wProject", "5.7.9", "5.8.0"),
}
PRODUCT = os.environ.get("MOCK_PRODUCT", "hive")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


def document():
    path, name, vulnerable, fixed = PRODUCTS[PRODUCT]
    version = vulnerable if MODE != "patched" else fixed
    if MODE == "other":
        name, version = "Another Product", "1.0.0"
    if PRODUCT == "wproject":
        return path, f"/*\nTheme Name: {name}\nVersion: {version}\n*/\n"
    # This plugin ships "Stable tag: trunk": only the changelog carries its version.
    stable = "trunk" if PRODUCT == "excel" else version
    return path, f"=== {name} ===\nStable tag: {stable}\n\n== Changelog ==\n\n= {version} =\n* Fixes.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path, body = document()
        if urlsplit(self.path).path == PREFIX + path:
            return self._send(200, body)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
