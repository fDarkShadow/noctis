#!/usr/bin/env python3
"""Theme stylesheets for the lot 2329 version tests (Wanderic, Fribbo, IPharm, Tripster, Soleil)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LOT2329_MODE", "patched")

# slug: (name, author, last affected release, later release)
THEMES = {
    "wanderic": ("Wanderic", "AncoraThemes", "1.0.10", "1.0.11"),
    "fribbo": ("Fribbo", "AncoraThemes", "1.1.0", "1.1.1"),
    "ipharm": ("IPharm", "axiomthemes", "1.2.3", "1.2.4"),
    "tripster": ("Tripster", "axiomthemes", "1.0.10", "1.0.11"),
    "soleil": ("Soleil", "axiomthemes", "1.17", "1.18"),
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
        for slug, (name, author, affected, later) in THEMES.items():
            if self.path == f"/wp-content/themes/{slug}/style.css":
                version = later if MODE == "patched" else affected
                if MODE == "other":
                    # Another theme installed under the same directory name.
                    name, author, slug = "Storefront", "Automattic", "storefront"
                self._send(200, f"/*\nTheme Name: {name}\nAuthor: {author}\nVersion: {version}\n"
                                f"Text Domain: {slug}\n*/\n", "text/css")
                return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
