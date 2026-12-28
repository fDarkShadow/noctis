#!/usr/bin/env python3
# Mock of the readme files of four WordPress plugins (lot 6040) (MOCK_PRODUCT selects one).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PRODUCTS = {
    # slug: (readme file, title line, vulnerable version, fixed or later version, extra line)
    "post-types-carousel-slider": ("readme.txt", "=== Post Carousel & Slider ===", "1.0.4", "1.0.5", ""),
    "partners": ("readme.txt", "=== Plugin Name ===", "0.2.0", "0.2.1", "[partners_login_form]"),
    "gsheetconnector-forminator": ("readme.txt", "=== GSheetConnector for Forminator Forms===", "1.0.12", "1.0.13", ""),
    "amberlink": ("readme.txt", "=== Amber ===", "1.4.4", "1.4.5", "Contributors: berkmancenter"),
}
MODE = os.environ.get("MOCK_MODE", os.environ.get("MOCK_DEFAULT", "patched"))
SLUG = os.environ.get("MOCK_PRODUCT", "partners")
NAME, TITLE, VULN, FIXED, EXTRA = PRODUCTS[SLUG]
VERSION = os.environ.get("MOCK_VERSION") or (VULN if MODE == "vuln" else FIXED)
README = os.environ.get("MOCK_PREFIX", "") + f"/wp-content/plugins/{SLUG}/{NAME}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != README:
            return self._send(404, "Not found")
        if MODE == "other":
            return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n")
        self._send(200, f"{TITLE}\nTested up to: 6.7\nStable tag: {VERSION}\n{EXTRA}\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
