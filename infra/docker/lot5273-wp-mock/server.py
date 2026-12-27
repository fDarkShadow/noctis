#!/usr/bin/env python3
# WordPress plugin readme / theme style.css pages for lot 5273.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "mla")
VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
OTHER = os.environ.get("LOT_VARIANT") == "other"

# product -> (path, title, affected release, fixed release)
FILES = {
    "mla": ("plugins/media-library-assistant/readme.txt", "Media Library Assistant", "3.17", "3.18"),
    "irp": ("plugins/intelly-related-posts/readme.txt", "Inline Related Posts", "3.6.0", "3.7.0"),
    "formula": ("themes/formula/style.css", "Formula", "0.5.1", "0.5.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path, title, affected, fixed = FILES[PRODUCT]
        if urlsplit(self.path).path != "/wp-content/" + path:
            return self.reply(404, "Not found")
        version = affected if VULN else fixed
        if OTHER:
            title = "Another Product"
        if path.endswith("style.css"):
            return self.reply(200, f"/*\nTheme Name: {title}\nVersion: {version}\n*/\n")
        return self.reply(200, f"\ufeff=== {title} ===\nStable tag: {version}\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
