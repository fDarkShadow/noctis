#!/usr/bin/env python3
"""WordPress theme stylesheets (AncoraThemes). MOCK_MODE: <vuln|patched|other>-<theme>"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE, _, THEME = os.environ.get("MOCK_MODE", "patched-weedles").partition("-")

# slug, theme name, vendor, last affected version, next version
THEMES = {
    "weedles": ("weedles", "Weedles", "AncoraThemes", "1.1.12", "1.1.13"),
    "petsland": ("petsland", "Pets Land", "AncoraThemes", "1.2.8", "1.2.9"),
    "snowmountain": ("snowmountain", "Snow Mountain", "AncoraThemes", "1.4.3", "1.4.4"),
    "indoor-plants": ("indoor-plants", "Indoor Plants", "AncoraThemes", "1.2.7", "1.2.8"),
    "tails": ("tails", "Tails", "AncoraThemes", "1.4.12", "1.4.13"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        slug, name, vendor, old, new = THEMES[THEME]
        if self.path.split("?", 1)[0] != "/wp-content/themes/%s/style.css" % slug:
            return self._send(404, "Not found")
        if MODE == "other":
            # Same directory, another theme.
            name, vendor = name + "ia Shop", "Another Author"
        version = new if MODE == "patched" else old
        self._send(200, "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n" % (name, vendor, version), "text/css")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
