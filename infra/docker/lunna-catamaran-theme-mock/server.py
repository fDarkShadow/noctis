#!/usr/bin/env python3
"""WordPress theme stylesheets (axiomthemes). MOCK_MODE: <vuln|patched|other>-<theme>"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE, _, THEME = os.environ.get("MOCK_MODE", "patched-lunna").partition("-")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# slug: theme name, last affected version, next version
THEMES = {
    "lunna": ("Lunna", "1.15", "1.16"),
    "catamaran": ("Catamaran", "1.15", "1.16"),
    "tacticool": ("Tacticool", "1.0.13", "1.0.14"),
    "basil": ("Basil", "1.3.12", "1.3.13"),
    "fabric": ("Fabric", "1.5.0", "1.5.1"),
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
        name, old, new = THEMES[THEME]
        if self.path.split("?", 1)[0] != PREFIX + "/wp-content/themes/%s/style.css" % THEME:
            return self._send(404, "Not found")
        author = "AxiomThemes"
        if MODE == "other":
            # Same directory and theme name, another vendor.
            author = "Another Author"
        version = new if MODE == "patched" else old
        self._send(200, "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n" % (name, author, version), "text/css")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
