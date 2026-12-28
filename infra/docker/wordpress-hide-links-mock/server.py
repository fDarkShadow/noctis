#!/usr/bin/env python3
"""Hide Links: vuln (active), patched (installed, inactive), noreadme (active, readme blocked), newer (active, a later release)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("HL_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self, method):
        form = ""
        if method == "POST":
            form = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query, keep_blank_values=True)
        SCRIPT = "<script>jQuery(document).ready(function($){\n    $('.link').replaceWith(function(){\n        return $(this).attr('data-link');\n    });\n});</script>"
        if path == "/":
            return self._send(200, "<html><body>Blog" + (SCRIPT if MODE != "patched" else "") + "</body></html>")
        if path == "/wp-content/plugins/hide-links/readme.txt" and MODE != "noreadme":
            version = "1.5.0" if MODE == "newer" else "1.4.2"
            return self._send(200, "=== Hide Links ===\nStable tag: " + version + "\n", "text/plain")
        return self._send(404, "Not found")

    def do_GET(self): self._route("GET")

    def do_POST(self): self._route("POST")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
