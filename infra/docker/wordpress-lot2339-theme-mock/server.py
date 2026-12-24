#!/usr/bin/env python3
"""WordPress theme stylesheets (Mikado / Elated themes). MOCK_MODE: <vuln|patched|other>-<theme>"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE, _, THEME = os.environ.get("MOCK_MODE", "patched-hendon").partition("-")

# slug, theme name, vendor, vulnerable version, fixed (or next) version
THEMES = {
    "hendon": ("hendon", "Hendon", "Mikado Themes", "1.6", "1.7"),
    "biagiotti": ("biagiotti", "Biagiotti", "Mikado Themes", "3.5.1", "3.5.2"),
    "powerlift": ("powerlift", "Powerlift", "Mikado Themes", "3.2", "3.2.1"),
    "theaisle": ("theaisle", "The Aisle", "Elated Themes", "2.9", "2.9.1"),
    "lekker": ("lekker", "Lekker", "Mikado Themes", "1.8", "1.8.1"),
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
        self._send(200, "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n" % (name, vendor, version), "text/css; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
