#!/usr/bin/env python3
"""WordPress home page with the Popup Anything preview screen (CVE-2024-32601).

PAOC_MODE: vuln (preview for any Referer naming post.php), patched (login needed, so the home page),
catchall (the container on every request, whatever the headers).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PAOC_MODE", "patched")
HOME = b"<!DOCTYPE html><html><head><title>Site</title></head><body>Home</body></html>"
PREVIEW = (b"<!DOCTYPE html><html><head><title>Popup Anything On Click - Preview</title></head><body>"
           b'<div id="paoc-customizer-container" class="paoc-customizer-container"></div></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        query = parse_qs(urlsplit(self.path).query)
        referer = self.headers.get("Referer", "")
        preview = MODE == "catchall" or (
            MODE == "vuln" and query.get("paoc-popup-preview") == ["1"] and "post.php" in referer
        )
        body = PREVIEW if preview else HOME
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
