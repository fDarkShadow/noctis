#!/usr/bin/env python3
"""WordPress mock for CVE-2025-26758, -26867, -26888, -26965 and -26975.

PRODUCT picks the product, WPMOCK_MODE vuln or patched. LOT_CASE: "other" serves another product's
readme / style.css, "nolog" has no Spotlight error log, "leftover" keeps the log on the fixed release,
"catchall" answers every uploads path with the log, "noreadme" hides the Amelia readme and serves a
home page loading its script.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "")
VULN = os.environ.get("WPMOCK_MODE", "patched") == "vuln"
CASE = os.environ.get("LOT_CASE", "")

# product -> (file, header, vulnerable release, fixed release)
PRODUCTS = {
    "spotlight": ("plugins/spotlight-social-photo-feeds/readme.txt",
                  "=== Spotlight Social Feeds - Block, Shortcode, and Widget ===", "1.7.1", "1.7.2"),
    "bulk": ("themes/bulk/style.css", "Theme Name: Bulk", "1.0.11", "1.0.12"),
    "wcml": ("plugins/woocommerce-multilingual/readme.txt",
             "=== WooCommerce Multilingual & Multicurrency with WPML ===", "5.3.8", "5.3.9"),
    "amelia": ("plugins/ameliabooking/readme.txt",
               "=== Booking for Appointments and Events Calendar - Amelia ===", "1.2.16", "1.2.17"),
    "testimonials": ("plugins/strong-testimonials/readme.txt", "=== Strong Testimonials ===",
                     "3.2.3", "3.2.4"),
}

LOG = "[2025-01-01T10:00:00+00:00] lab failure\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        file, header, vuln_release, fixed = PRODUCTS[PRODUCT]
        release = vuln_release if VULN else fixed
        if PRODUCT == "amelia" and CASE == "noreadme":
            if path == "/":
                return self._send(200, '<script src="/wp-content/plugins/ameliabooking/public/js/frontend/'
                                       f'amelia-booking.js?ver={release}"></script>', "text/html")
            return self._send(404, "<html><body>Not found</body></html>", "text/html")
        if path == f"/wp-content/{file}":
            if PRODUCT == "bulk":
                author = "Another Author" if CASE == "other" else "Themes4WP"
                return self._send(200, f"/*\n{header}\nAuthor: {author}\nVersion: {release}\n*/\n", "text/css")
            if CASE == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n")
            return self._send(200, f"{header}\nStable tag: {release}\n")
        if PRODUCT == "spotlight" and path.startswith("/wp-content/uploads/"):
            if CASE == "catchall":
                return self._send(200, LOG)
            if (path == "/wp-content/uploads/spotlight-error-log.txt" and CASE != "nolog"
                    and (VULN or CASE == "leftover")):
                return self._send(200, LOG)
        return self._send(404, "<html><body>Not found</body></html>", "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
