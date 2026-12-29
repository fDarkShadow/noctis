#!/usr/bin/env python3
"""Booking and Rental Manager (WpRently) mock for CVE-2025-22720.

WPR_MODE     vuln (2.2.1: the FAQ form action answers anonymous requests) or patched (2.2.2: 403 "-1")
WPR_VARIANT  "" default; "setup" admin-ajax redirects (quick setup not done); "echo" a catch-all echoing requests
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote

from mocklib import serve

VULN = os.environ.get("WPR_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPR_VARIANT", "")
README = "/wp-content/plugins/booking-and-rental-manager-for-woocommerce/readme.txt"
FORM = ("<div class='rbfw_remove_area rbfw_faq_item' data-id=\"1\" data-status=\"\">"
        "<button type=\"button\" class=\"rbfw_save_faq_content_btn ppof-button\">Save</button></div>")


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
        if VARIANT == "echo":
            return self._send(200, "You asked for " + unquote(self.path))
        if self.path == README:
            title = "=== Rental and Booking Manager for Bike, Car, Dress, Resort - WpRently ==="
            if VULN:
                return self._send(200, title + "\nStable tag: trunk\n\n== Changelog ==\n\n= 2.2.1 =\n", "text/plain")
            return self._send(200, title + "\nStable tag: 2.2.2\n\n== Changelog ==\n\n= 2.2.2 =\n", "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if VARIANT == "echo":
            return self._send(200, "You sent " + raw)
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if VARIANT == "setup":
            self.send_response(302)
            self.send_header("Location", "/wp-admin/edit.php?post_type=rbfw_item&page=rbfw_quick_setup")
            self.send_header("Content-Length", "0")
            return self.end_headers()
        if parse_qs(raw).get("action") != ["get_rbfw_add_faq_content"]:
            return self._send(400, "0")
        if not VULN:
            return self._send(403, "-1")
        self._send(200, FORM)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
