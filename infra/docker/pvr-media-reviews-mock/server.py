#!/usr/bin/env python3
"""WooCommerce + PVR Media Reviews mock: review media upload (CVE-2026-128900)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: 1.3.7 stores the .php and runs it. patched: 1.3.8 refuses it. other: another plugin at the same path.
# refused: 1.3.7 whose upload is refused (only the readme version can tell).
MODE = os.environ.get("PVR_MODE", "patched")
VERSION = "1.3.7" if MODE in ("vuln", "refused") else "1.3.8"
UPLOADS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        # WordPress escapes slashes in JSON.
        self._send(code, json.dumps(obj).replace("/", "\\/"), "application/json")

    def do_GET(self):
        if self.path == "/wp-content/plugins/pvr-media-reviews-for-woocommerce/readme.txt":
            name = "Another Reviews Plugin" if MODE == "other" else "Photo & Video Reviews for WooCommerce — PVR Media Reviews"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, VERSION), "text/plain")
        if self.path.startswith("/?rest_route=/wc/store/v1/products"):
            return self._json(200, [{"id": 10, "permalink": "http://shop.example/?product=widget"}])
        if self.path == "/?product=widget":
            return self._send(200, '<script>var PVREV = {"nonces":{"upload_media":"cd2c6d72b3"},'
                                   '"upload_token":"1798009382.d4e3154b09cb"};</script>')
        if self.path in UPLOADS:
            return self._send(200, UPLOADS[self.path])
        self._send(404, "Not Found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != "/wp-admin/admin-ajax.php" or "pvrev_upload_media" not in body:
            return self._send(400, "0")
        name = re.search(r'filename="([^"]+)"', body)
        php = re.search(r"<\?php echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END';", body)
        if MODE != "vuln" or not name or not php:
            return self._json(400, {"success": False, "data": {"message": "File type not allowed"}})
        path = "/wp-content/uploads/pvr-reviews/2026/12/product_unknown/" + name.group(1)
        UPLOADS[path] = "GIF89aNOCTIS%dEND" % (int(php.group(1)) * int(php.group(2)))
        self._json(200, {"success": True, "data": {"url": "http://shop.example" + path}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
