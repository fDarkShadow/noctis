#!/usr/bin/env python3
"""WordPress emulation for the lot 5044 tests (2024 XSS version checks): readme files and home page assets."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

from mocklib import serve

VULN = os.environ.get("LOT5044_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")

# product -> (slug, readme file, readme title, vulnerable version, patched version)
PRODUCTS = {
    "booking": ("booking-activities", "readme.txt", "Booking Activities",
                "1.15.19", "1.15.20"),
    "hype": ("tumult-hype-animations", "readme.txt", "Tumult Hype Animations",
             "1.9.11", "1.9.13"),
    "mailster": ("mailster", "readme.txt", "Mailster - Email Newsletter Plugin for WordPress",
                 "4.0.6", "4.0.7"),
    "aior": ("all-in-one-redirection", "README.txt", "All In One Redirection",
             "2.2.0", "2.3"),
    "slider": ("header-image-slider", "readme.txt", "Header Image Slider",
               "0.3", "0.4"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, unquote(self.path), "text/html; charset=UTF-8")
        path = urlparse(self.path).path
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "Not found")
            path = path[len("/blog"):]
        if PRODUCT not in PRODUCTS:
            return self._send(404, "Not found")
        slug, readme, title, vuln_ver, fixed_ver = PRODUCTS[PRODUCT]
        ver = vuln_ver if VULN else fixed_ver
        base = f"/wp-content/plugins/{slug}"
        if path == f"{base}/{readme}" and MODE not in ("assets", "libs"):
            if MODE == "other":
                return self._send(200, f"=== Another Plugin ===\nStable tag: {vuln_ver}\n")
            if MODE == "tester":
                return self._send(200, "=== Mailster WordPress Newsletter Plugin ===\nStable tag: 2.0.3\n\n"
                                  "A compatibility tester for the Mailster newsletter plugin.\n")
            stable = "trunk" if PRODUCT == "hype" else ver
            return self._send(200, f"=== {title} ===\nStable tag: {stable}\n\n== Changelog ==\n\n= {ver} =\n")
        if path == "/":
            assets = ""
            if MODE == "assets":
                assets = f'<script src="{base}/js/global-var.min.js?ver={ver}"></script>'
            elif MODE == "libs":
                lib_ver = "4.0.1" if PRODUCT == "mailster" else "1.0.1"  # a bundled library's own version
                assets = f'<script src="{base}/lib/select2/select2.min.js?ver={lib_ver}"></script>'
            return self._send(200, f"<html><body>{assets}home</body></html>", "text/html; charset=UTF-8")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
