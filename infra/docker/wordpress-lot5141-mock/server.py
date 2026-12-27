#!/usr/bin/env python3
# Mock of the WordPress plugins of CVE-2024-13875 (WP-PManager), -13876 (mEintopf), -13877 (Passbeemedia Web Push
# Notification), -13878 (SpotBot) and -13880 (My Quota). MOCK_PRODUCT picks one (its slug).
# MOCK_MODE: vuln, patched, other (another product), catchall (same page everywhere).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "spotbot")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
# Set by the image: inventories override MOCK_MODE with the other modes on either image.
PATCHED_IMAGE = os.environ.get("MOCK_IMAGE", "patched") == "patched"

PRODUCTS = {
    # slug: (readme title, affected readme version, later version)
    "wp-programmmanager": ("Plugin Name", "1.2", "1.3"),
    "meintopf": ("mEintopf", "0.2.1", "0.2.2"),
    "passbeemedia-web-push-notifications": ("Passbeemedia Web Push Notification", "4.3", "4.4"),
    "spotbot": ("SpotBot", "0.1.8", "0.1.9"),
    "my-quota": ("My Quota", "1.0.8", "1.0.9"),
}
TITLE, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = FIXED_VERSION if PATCHED_IMAGE else VULN_VERSION
BASE = f"/wp-content/plugins/{PRODUCT}"


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 0.1\n\n== Changelog ==\n\n= 0.1 =\n* First release\n"
    bom = "\ufeff" if PRODUCT == "passbeemedia-web-push-notifications" else ""
    extra = "With the wp-programmmanager plugin you show programms.\n" if PRODUCT == "wp-programmmanager" else ""
    log = "" if PRODUCT == "passbeemedia-web-push-notifications" else f"\n== Changelog ==\n\n= {VERSION} =\n* Changes\n"
    return f"{bom}=== {TITLE} ===\nStable tag: {VERSION}\n\n{extra}{log}"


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
        url = urlsplit(self.path)
        path = unquote(url.path)
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if path == BASE + "/readme.txt":
            return self._send(200, readme(), "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
