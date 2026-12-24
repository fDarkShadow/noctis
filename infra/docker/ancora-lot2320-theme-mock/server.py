#!/usr/bin/env python3
"""WordPress theme stylesheets (AncoraThemes). MOCK_MODE: <vuln|patched|other>-<theme>"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE, _, THEME = os.environ.get("MOCK_MODE", "patched-tourimo").partition("-")

# slug, theme name, vendor, last affected version, next version
THEMES = {
    "tourimo": ("tourimo", "Tourimo", "AncoraThemes", "1.2.3", "1.2.4"),
    "integro": ("integro", "Integro", "AncoraThemes", "1.8.0", "1.8.1"),
    "otaku": ("otaku", "Otaku", "AncoraThemes", "1.8.0", "1.8.1"),
    "healthhub": ("healthhub", "HealthHub", "AncoraThemes", "1.3.0", "1.3.1"),
    "frame": ("frame", "Frame", "AncoraThemes", "2.4.0", "2.4.1"),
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
