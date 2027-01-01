#!/usr/bin/env python3
"""WordPress readme version markers for WP Email Capture, Constant Contact + WooCommerce and TrueBooker.
PRODUCT picks one; MODE vuln|patched; VARIANT '' (readme), 'subdir' (WordPress under /blog), 'other' (nothing of
the product) or 'foreign' (another plugin's readme under the same slug)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
VARIANT = os.environ.get("VARIANT", "")

# product: (readme file, readme title, affected version, fixed version)
PLUGINS = {
    "wp-email-capture": ("readme.txt", "Email Marketing Plugin - WP Email Capture", "3.12.4", "3.12.5"),
    "constant-contact-woocommerce": ("README.txt", "Constant Contact + WooCommerce", "2.4.1", "2.4.2"),
    "truebooker-appointment-booking": ("readme.txt", "Appointment Booking and Scheduler Plugin - Truebooker",
                                       "1.1.0", "1.1.1"),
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
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if VARIANT != "other" and PRODUCT in PLUGINS:
            readme, title, old, new = PLUGINS[PRODUCT]
            base = "/blog" if VARIANT == "subdir" else ""
            if path == f"{base}/wp-content/plugins/{PRODUCT}/{readme}":
                who = "Another Plugin" if VARIANT == "foreign" else title
                return self._send(200, f"=== {who} ===\nStable tag: {old if VULN else new}\n")
        if path == "/":
            return self._send(200, "<html><body>WordPress</body></html>", "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
