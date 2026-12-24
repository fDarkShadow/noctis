#!/usr/bin/env python3
"""Mock for CVE-2025-52802/52803/52804/52805/53208. MOCK_MODE = <vuln|patched|other|...>-<product>."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve   # provided by noctis/py-mock-base

MODE, _, PRODUCT = os.environ.get("MOCK_MODE", "patched-youtube").rpartition("-")
MAYA_IPS = {"18.138.50.235", "3.1.207.200", "13.229.160.234", "3.1.199.75"}
STYLE = "/*\nTheme Name: {0}\nAuthor: {1}\nVersion: {2}\nText Domain: {3}\n*/\n"
THEMES = {
    "sala": {"vuln": "1.1.3", "patched": "1.1.4"},
    "nuss": {"vuln": "1.3.7.1", "patched": "1.3.8"},
}
READMES = {
    "leyka": ("leyka", "Leyka", {"vuln": "3.32.1", "upper": "3.32", "patched": "3.32.2", "other": "3.32.1"}),
    "maya": ("paymaya-checkout-for-woocommerce", "Maya Business Plugin",
             {"vuln": "1.2.0", "proxied": "1.2.0", "open": "1.1.5", "patched": "1.3.0", "other": "1.2.0",
              "rejects": "1.3.1"}),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if code != 204:
            self.wfile.write(body)

    def do_GET(self):
        if PRODUCT in THEMES and self.path == f"/wp-content/themes/{PRODUCT}/style.css":
            name = PRODUCT.capitalize()
            if MODE == "other":
                return self._send(200, STYLE.format(name + " Kids", "Someone Else", "1.0.0", PRODUCT + "-kids"), "text/css")
            return self._send(200, STYLE.format(name, "Uxper", THEMES[PRODUCT][MODE], PRODUCT), "text/css")
        if PRODUCT in READMES:
            slug, name, versions = READMES[PRODUCT]
            readme = "README.txt" if MODE == "upper" else "readme.txt"
            if self.path == f"/wp-content/plugins/{slug}/{readme}":
                title = "Other Donations" if MODE == "other" else name
                return self._send(200, f"=== {title} ===\nStable tag: {versions[MODE]}\n")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        # "subdir": the web root answers every POST with a list, WordPress lives in /blog.
        if PRODUCT == "youtube" and MODE == "subdir" and self.path == "/wp-admin/admin-ajax.php":
            return self._send(200, "[]", "application/json")
        root = "/blog" if MODE == "subdir" else ""
        if PRODUCT == "youtube" and self.path == root + "/wp-admin/admin-ajax.php":
            action = parse_qs(body).get("action", [""])[0]
            if MODE == "catchall":
                return self._send(200, "[]", "application/json")
            if MODE in ("vuln", "subdir") and action == "yt_to_posts_getPostTypeCats":
                return self._send(200, '[{"id":1,"name":"Uncategorized"}]', "text/html")
            return self._send(400, "0")
        if PRODUCT == "maya" and re.match(r"^/\?wc-api=cynder_paymaya_payment$", self.path):
            forged = self.headers.get("CF-Connecting-IP") in MAYA_IPS
            if MODE == "vuln":          # <= 1.2.0: trusts the header
                return self._send(204 if forged else 400, "")
            if MODE == "open":          # older releases: no source check at all
                return self._send(204, "")
            if MODE in ("patched", "proxied", "rejects"):   # signature check, or a proxy rewrites the header
                return self._send(400, "")
            return self._send(200, "<html>home</html>", "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
