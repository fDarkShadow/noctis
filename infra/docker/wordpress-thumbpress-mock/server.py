#!/usr/bin/env python3
"""WordPress + ThumbPress mock: readme, home page, media list and the image proxy."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("THUMBPRESS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
HTML = "text/html; charset=UTF-8"
JSON = "application/json; charset=UTF-8"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct=HTML, extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        png = b"\x89PNG\r\n\x1a\nmock"
        cache = {"Cache-Control": "public, max-age=31536000"}
        if VARIANT == "catch_all":
            return self._send(200, png, "image/png", cache)
        if VARIANT == "other":
            return self._send(200, "<html><img src='/wp-content/uploads/2026/12/a.png'></html>")
        if self.path == "/wp-content/plugins/image-sizes/readme.txt":
            version = "5.8.37" if VARIANT == "old_branch" else "6.4" if VULN else "6.5"
            return self._send(200, f"=== ThumbPress – Compress Images ===\n\nStable tag: {version}\n", "text/plain")
        if self.path == "/":
            img = "" if VARIANT == "no_image" else "<img src='/wp-content/uploads/2026/12/a.png'>"
            return self._send(200, f"<html>{img}</html>")
        if self.path.startswith("/?rest_route=/wp/v2/media"):
            return self._send(200, "[]", JSON)
        if self.path.startswith("/?thumbpress_image="):
            if VARIANT == "protected":
                return self._send(403, "Hotlinking not allowed.", "text/plain")
            if VULN:
                if self.path == "/?thumbpress_image=2026/12/a.png":
                    return self._send(200, png, "image/png", cache)
                return self._send(404, "")
            return self._send(200, "<html>Home</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
