#!/usr/bin/env python3
"""WordPress theme style.css mock (Sober, Basel, AdForest). PRODUCT picks the theme, VARIANT=other another theme."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("WPTHEME_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "sober")
VARIANT = os.environ.get("VARIANT", "")

# folder: (name, author, last vulnerable version, fixed version)
THEMES = {
    "sober": ("Sober", "UIXThemes", "3.5.11", "3.5.12"),
    "basel": ("Basel", "xtemos", "5.9.1", "5.9.2"),
    "adforest": ("AdForest", "Scripts Bundle", "6.0.11", "6.0.12"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?")[0] != f"/wp-content/themes/{PRODUCT}/style.css":
            return self._send(404, "Not found")
        name, author, old, fixed = THEMES[PRODUCT]
        domain = PRODUCT
        if VARIANT == "other":
            name, author, domain = "Some Other Theme", "Someone", "other"
        version = old if VULN else fixed
        self._send(200, f"/*\nTheme Name: {name}\nAuthor: {author}\nVersion: {version}\nText Domain: {domain}\n*/\n", "text/css")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
