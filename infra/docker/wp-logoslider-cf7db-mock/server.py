#!/usr/bin/env python3
# Mock of the WordPress plugins of CVE-2025-31571 (The Logo Slider), -31573 (PeproDev CF7 Database), -31578 (Fonts
# Manager), -31582 (Contact Form vCard Generator) and -31594 (Auto scroll for reading). MOCK_PRODUCT picks one.
# Titles, stable tags and headings are those of the official packages; the "patched" releases are invented, as no
# fix is listed. MOCK_MODE: vuln or patched. MOCK_VARIANT: other (another plugin). MOCK_PREFIX: sub-directory.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "logo")
MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# key: (plugin file, title, vuln stable tag, patched stable tag, changelog heading)
PRODUCTS = {
    "logo": ("the-logo-slider/readme.txt", "The Logo Slider", "1.0", "1.0.1", "= {} ="),
    "cf7db": ("pepro-cf7-database/readme.txt", "PeproDev CF7 Database", "2.0.0", "2.0.1", "= {} ="),
    "fonts": ("fonts-manager-custom-fonts/readme.txt", "Fonts Manager | Custom Fonts", "1.2", "1.3", "= {} ="),
    "vcard": ("contact-form-vcard-generator/readme.txt", "Contact Form vCard Generator", "2.4", "2.5", "= {} ="),
    "asr": ("auto-scroll-for-reading/README.txt", "Auto scroll for reading", "1.1.4", "1.1.5", "= {} ="),
}
FILE, TITLE, VULN, FIXED, HEADING = PRODUCTS[PRODUCT]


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
        if urlsplit(self.path).path != f"{PREFIX}/wp-content/plugins/{FILE}":
            return self._send(404, "Not found")
        title, tag = TITLE, VULN if MODE == "vuln" else FIXED
        if VARIANT == "other":
            title, tag = "Some Other Plugin", "0.1"
        text = f"=== {title} ===\nStable tag: {tag}\n\n== Changelog ==\n\n{HEADING.format(tag)}\n* Changes\n"
        self._send(200, text, "text/plain; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
