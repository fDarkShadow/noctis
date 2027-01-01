#!/usr/bin/env python3
"""Mock for Jobmonster (CVE-2025-57888), WP Compress (CVE-2025-57899) and Church Admin (CVE-2025-57896).

WP_PRODUCT  jobmonster | compress | church
WP_MODE     vuln      last affected release (Church Admin also runs its upload action for visitors)
            version   Church Admin only: admin-ajax.php blocked, affected readme
            patched   fixed release
            catchall  unrelated server answering every request with an empty 200
            other     another product under the same paths
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "church")
MODE = os.environ.get("WP_MODE", "patched")
PATCHED = MODE == "patched"

FILES = {
    "jobmonster": ("/wp-content/themes/noo-jobmonster/style.css",
                   "/*\nTheme Name: Jobmonster\nAuthor: NooTheme\nVersion: {}\n*/\n", "4.8.0", "4.8.1"),
    "compress": ("/wp-content/plugins/wp-compress-image-optimizer/readme.txt",
                 "=== WP Compress - Instant Performance & Speed Optimization  ===\nStable tag: {}\n", "6.50.54", "6.50.55"),
    "church": ("/wp-content/plugins/church-admin/readme.txt",
               "=== Church Admin ===\nContributors: andy_moyle\nStable tag: {}\n", "5.0.26", "5.0.27"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, template, last, fixed = FILES[PRODUCT]
        if MODE == "catchall":
            return self._send(200, "")
        if self.path.split("?")[0] != path:
            return self._send(404, "Not found")
        if MODE == "other":
            return self._send(200, "=== Other Product ===\nTheme Name: Other\nStable tag: 1.0\nVersion: 1.0\n")
        self._send(200, template.format(fixed if PATCHED else last))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if MODE == "catchall":
            return self._send(200, "")
        if PRODUCT != "church" or self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "version":
            return self._send(403, "Forbidden")
        if form.get("action") != ["church_admin_image_upload"] or MODE == "other":
            return self._send(400, "0")
        if PATCHED:
            return self._send(403, "-1")
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
