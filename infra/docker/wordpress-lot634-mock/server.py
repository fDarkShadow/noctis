#!/usr/bin/env python3
"""Mock for two WordPress version tests (Tutor LMS CVE-2025-13673, Listee theme CVE-2025-12981).

LOT634_PRODUCT: tutor or listee. LOT634_MODE: vuln or patched. LOT634_VARIANT=other serves another product's file.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("LOT634_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT634_PRODUCT", "tutor")
OTHER = os.environ.get("LOT634_VARIANT") == "other"

if PRODUCT == "listee":
    PATH = "/wp-content/themes/listee/style.css"
    BODY = "/*\r\nTheme Name: %s\r\nVersion: %s\r\n*/\r\n" % ("Other Theme" if OTHER else "Listee", "1.1.6" if VULN else "1.1.7")
else:
    PATH = "/wp-content/plugins/tutor/readme.txt"
    BODY = "=== %s ===\nStable tag: %s\n" % ("Another Plugin" if OTHER else "Tutor LMS", "3.9.6" if VULN else "3.9.7")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == PATH
        data = (BODY if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
