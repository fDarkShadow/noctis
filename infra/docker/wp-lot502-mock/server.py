#!/usr/bin/env python3
"""WordPress version mock: Law Office, Invetex, N7 Golf Club and Asia Garden style.css, Barcode Scanner readme.txt.

LOT502_MODE: vuln (last affected releases) | patched (releases above the ranges) | trunk (readme of the releases before 1.13.2)
| other (another product at the same path, with an affected version).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LOT502_MODE", "patched")
# folder: (theme name, affected release, release above the range)
THEMES = {
    "law-office": ("Law Office", "3.20", "3.21"),
    "invetex": ("Invetex", "2.18", "2.19"),
    "n7-golf-club": ("N7 | Golf Club Sports & Events", "2.21", "2.22"),
    "asia-garden": ("Asia Garden", "1.3.1", "1.3.2"),
}
README = "/wp-content/plugins/barcode-scanner-lite-pos-to-manage-products-inventory-and-orders/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == README:
            name = "Another Plugin" if MODE == "other" else "Barcode Scanner (+Mobile App) - Inventory manager"
            version = {"patched": "1.13.2", "trunk": "trunk"}.get(MODE, "1.13.1")
            return self._send(200, "\ufeff=== %s\nStable tag: %s\n" % (name, version), "text/plain; charset=UTF-8")
        parts = path.split("/")
        if parts[1:3] == ["wp-content", "themes"] and parts[4:] == ["style.css"] and parts[3] in THEMES:
            name, old, new = THEMES[parts[3]]
            if MODE == "other":
                name = "Another Theme"
            return self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (name, new if MODE == "patched" else old),
                              "text/css")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
