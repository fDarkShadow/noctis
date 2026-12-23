#!/usr/bin/env python3
"""WordPress theme stylesheets: EmojiNation, Gamezone, Gamic, Good Homes, Gunslinger."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("WPLOT532_MODE", "patched") == "vuln"

# slug -> (theme name, last affected version, first version past the affected range)
THEMES = {
    "emojination": ("EmojiNation", "1.0.12", "1.0.13"),
    "gamezone": ("Gamezone", "1.1.11", "1.1.12"),
    "gamic": ("Gamic", "1.19", "1.19.1"),
    "good-homes": ("Good Homes", "1.3.13", "1.3.14"),
    "gunslinger": ("Gunslinger", "1.11", "1.11.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        for slug, (name, old, new) in THEMES.items():
            if self.path == f"/wp-content/themes/{slug}/style.css":
                version = old if VULN else new
                self._send(200, f"/*\nTheme Name: {name}\nVersion: {version}\nText Domain: {slug}\n*/\n", "text/css")
                return
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
