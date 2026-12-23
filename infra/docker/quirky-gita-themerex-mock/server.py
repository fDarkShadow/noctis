#!/usr/bin/env python3
"""Lot 615: WordPress themes announced by their style.css, affected or newer."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln | patched | other (a child theme) | other_vendor (same theme name by another author)
MODE = os.environ.get("LOT615_MODE") or os.environ.get("LOT615_BASE", "patched")
THEMES = {
    "quirky": ("Quirky", "1.23", "1.24"),
    "top-dog": ("Top Dog", "1.0.5", "1.0.6"),
    "medeus": ("Medeus", "1.14", "1.15"),
    "printo": ("Printo", "1.11", "1.12"),
    "gita": ("Gita", "1.11", "1.12"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/css"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        for slug, (name, old, new) in THEMES.items():
            if self.path == "/wp-content/themes/%s/style.css" % slug:
                if MODE == "other":
                    name += " Child"
                author = "Someone Else" if MODE == "other_vendor" else "ThemeREX"
                return self._send(200, "/*\r\nTheme Name: %s\r\nAuthor: %s\r\nVersion: %s\r\n*/\r\n" % (name, author, new if MODE == "patched" else old))
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
