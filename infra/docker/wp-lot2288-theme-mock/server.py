#!/usr/bin/env python3
"""WordPress theme stylesheets (Mikado-Themes). MOCK_MODE: <vuln|patched|other>-<theme>"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE, _, THEME = os.environ.get("MOCK_MODE", "patched-foton").partition("-")

# slug, theme name, vendor, vulnerable version, fixed (or next) version
THEMES = {
    "foton": ("foton", "Foton", "Mikado Themes", "2.5.2", "2.6.1"),
    "dor": ("dor", "Dør", "Mikado Themes", "2.4", "2.4.1"),
    "wanderland": ("wanderland", "Wanderland", "Mikado Themes", "1.7.1", "1.7.2"),
    "backpacktraveler": ("backpacktraveler", "Backpack Traveler", "Mikado Themes", "2.10.2", "2.10.3"),
    "wilmer": ("wilmer", "Wilmër", "Mikado Themes", "3.4.1", "3.4.2"),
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
