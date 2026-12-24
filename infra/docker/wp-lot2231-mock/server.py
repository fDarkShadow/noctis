#!/usr/bin/env python3
"""Mock of theme stylesheets and a plugin readme for CVE-2025-69371, 69372, 69382 and 69404.

WP_MODE is <vuln|patched|other>-<slug>. patched: the first release above the affected range. other: another product
with a neighbouring name."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

KIND, SLUG = os.environ.get("WP_MODE", "patched-kindlycare").split("-", 1)

# slug: (name, author, last affected, patched, other name)
THEMES = {
    "kindlycare": ("KindlyCare", "AncoraThemes", "1.6.1", "1.6.2", "KindlyCare Child"),
    "sevenhills": ("SevenHills", "ThemeREX", "1.6.2", "1.6.3", "SevenHills Child"),
    "extremestore": ("Extreme Store", "ThemeREX", "1.5.10", "1.5.11", "Extreme Sport"),
}
PLUGIN = "themesflat-elementor"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if SLUG in THEMES and self.path == "/wp-content/themes/%s/style.css" % SLUG:
            name, author, last, fixed, other = THEMES[SLUG]
            version = {"vuln": last, "patched": fixed, "other": "1.0"}[KIND]
            if KIND == "other":
                name = other
            return self._send(200, "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\nbody{}\n" % (name, author, version), "text/css")
        if SLUG == PLUGIN and self.path == "/wp-content/plugins/%s/readme.txt" % PLUGIN:
            name = "Themesflat Addons For Elementor" if KIND == "other" else "Themesflat Elementor"
            version = {"vuln": "1.0.1", "patched": "1.0.2", "other": "1.0.0"}[KIND]
            return self._send(200, "=== %s ===\nContributors: themesflat\nStable tag: %s\n" % (name, version), "text/plain")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
