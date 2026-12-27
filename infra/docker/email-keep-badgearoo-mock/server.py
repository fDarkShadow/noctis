#!/usr/bin/env python3
# Mock of the WordPress plugin readmes of CVE-2024-13825 (Email Keep), -13827 (Razorpay Subscription Button
# Elementor), -13828 (Badgearoo) and -13839 (Company Directory). MOCK_PRODUCT picks one. The vuln titles, Stable
# tags and changelog headings are those of the official packages; where no fixed release exists the patched
# readme is an invented next release. MOCK_MODE "other" serves another product's readme.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "ek")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
VARIANT = os.environ.get("MOCK_IMAGE", "patched")

# key: (slug, vuln (title, Stable tag, changelog), patched (title, Stable tag, changelog))
PRODUCTS = {
    'ek': ('email-keep',
           ('Email Keep', '1.1', ['1.0', '1.1']),
           ('Email Keep', '1.2', ['1.2', '1.1'])),
    'rz': ('razorpay-subscription-button-elementor',
           ('Razorpay Subscription Button Elementor Plugin', '1.0.3', ['1.0.3', '1.0.2']),
           ('Razorpay Subscription Button Elementor Plugin', '1.0.4', ['1.0.4', '1.0.3'])),
    'bg': ('badgearoo',
           ('Badgearoo', 'trunk', ['1.0.14 (28/02/2017)', '1.0.13 (16/07/2016)']),
           ('Badgearoo', 'trunk', ['1.0.15 (01/01/2025)', '1.0.14 (28/02/2017)'])),
    'sd': ('staff-directory-pro',
           ('Staff Directory Plugin: Company Directory', '4.3', ['4.3', '4.2']),
           ('Staff Directory Plugin: Company Directory', '4.4', ['4.4', '4.3'])),
}
SLUG, VULN, FIXED = PRODUCTS[PRODUCT]
README = f"{PREFIX}/wp-content/plugins/{SLUG}/readme.txt"


def readme():
    title, version, log = FIXED if VARIANT == "patched" else VULN
    if MODE == "other":
        title, version, log = "Some Other Product", "0.1", ["0.1"]
    changes = "".join(f"= {h} =\n* Changes\n\n" for h in log)
    return f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n{changes}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == README:
            return self._send(200, readme(), "text/plain; charset=utf-8")
        if path == f"{PREFIX}/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
