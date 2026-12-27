#!/usr/bin/env python3
"""WordPress plugin readme mock for CVE-2024-30431 / 56296 / 30435 / 30439 / 30441 / 30447 (LOT5043_APP)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5043_MODE_VARIANT", "patched") == "vuln"
APP = os.environ.get("LOT5043_APP", "mangboard")
MODE = os.environ.get("LOT5043_MODE", "")
DIR = os.environ.get("LOT5043_DIR", "")

# app: (slug, readme title, last affected, first fixed)
APPS = {
    "mangboard": ("mangboard", "Mang Board WP", "1.8.0", "1.8.1"),
    "mangboard184": ("mangboard", "Mang Board WP", "1.8.4", "1.8.5"),
    "nexter": ("the-plus-addons-for-block-editor", "The Plus Blocks for Block Editor | Gutenberg", "3.2.5", "3.2.6"),
    "limit": ("limit-attempts", "Limit Attempts by BestWebSoft - WordPress Anti-Bot and Security Plugin for Login and Forms", "1.2.9", "1.3.0"),
    "postgrid": ("post-grid", "Post Grid, Form Maker, Popup Maker - Combo Blocks", "2.2.74", "2.2.76"),
    "cis": ("creative-image-slider", "Creative Image Slider - Responsive Slider Plugin", "2.1.3", "2.5.0"),
}
SLUG, TITLE, OLD, NEW = APPS[APP]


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
        path = urlsplit(self.path).path
        if MODE == "catchall":
            # The same page for every URL, repeating the version line without the readme title.
            return self._send(200, f"<html><body>Welcome\nStable tag: {OLD}\n</body></html>")
        if path == f"{DIR}/wp-content/plugins/{SLUG}/readme.txt":
            title = "Some Other Plugin" if MODE == "other" else TITLE
            bom = "\ufeff" if APP.startswith("mangboard") else ""
            return self._send(200, f"{bom}=== {title} ===\nStable tag: {OLD if VULN else NEW}\n", "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
