#!/usr/bin/env python3
"""WordPress shop/library plugins mock (CVE-2026-56025/56029/56034/56036/56043).

LOT76_MODE: vuln, patched, other (unrelated readmes), blocked (vulnerable tags, fixed behaviour)."""
import base64
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT76_MODE", "patched")
NONCE = "0123456789"
# slug: (readme file, header, vulnerable tag, fixed tag)
PLUGINS = {
    "paymob-for-woocommerce": ("readme.txt", "Paymob for WooCommerce", "4.1.2", "4.1.3"),
    "corvuspay-woocommerce-integration": ("readme.txt", "CorvusPay WooCommerce Payment Gateway", "2.7.4", "2.7.5"),
    "library-management-system": ("README.txt", "Library Management System", "3.5.7", "3.5.8"),
    "pgall-for-woocommerce": ("readme.txt", "워드프레스 결제 심플페이 - 우커머스 결제 플러그인", "5.5.6", "5.5.7"),
    "customer-reviews-woocommerce": ("readme.txt", "Customer Reviews for WooCommerce", "5.110.1", "5.111.0"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8", location=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        for slug, (name, header, vuln, fixed) in PLUGINS.items():
            if url.path == "/wp-content/plugins/%s/%s" % (slug, name):
                if MODE == "other":
                    header = "Some Other Plugin"
                tag = fixed if MODE == "patched" else vuln
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (header, tag))
        if url.path == "/" and url.query == "pagename=wp-library-books" and MODE != "other":
            page = '<script>var owt7_library = {"ajaxurl":"/wp-admin/admin-ajax.php","ajax_nonce":"%s"};</script>'
            return self._send(200, page % NONCE, "text/html")
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        body = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if url.path == "/" and url.query == "wc-api=corvuspay-cancel" and MODE in ("vuln", "patched"):
            if MODE == "vuln":
                return self._send(302, "", location="/cart/?cancel_order=true&order&order_id=0&redirect&_wpnonce=abc")
            return self._send(500, "<title>CorvusPay Cancel URL Failure</title>Invalid CorvusPay signature.", "text/html")
        if url.path == "/wp-admin/admin-ajax.php" and body.get("owt7_lms_nonce") == [NONCE]:
            if body.get("param") == ["owt7_lms_do_user_checkout"]:
                try:
                    value = base64.b64decode(body.get("book_id", [""])[0]).decode()
                except ValueError:
                    value = ""
                m = re.search(r"SLEEP\((\d)\)", value)
                if m and MODE == "vuln":
                    time.sleep(int(m.group(1)))
                return self._send(200, '{"sts":0,"msg":"No book found","arr":[]}', "application/json")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
