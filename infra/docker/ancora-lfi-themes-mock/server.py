#!/usr/bin/env python3
"""Theme stylesheets for the lot 2299 version tests (Militarology, Mamita, Gracioza, Kings & Queens, Ludos Paradise)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LOT2299_MODE", "patched")

# slug: (name, author, last affected release, later release)
THEMES = {
    "militarology": ("Militarology", "AncoraThemes", "1.0.15", "1.0.16"),
    "mamita": ("Mamita", "AncoraThemes", "1.0.9", "1.0.10"),
    "gracioza": ("Gracioza", "AncoraThemes", "1.0.15", "1.0.16"),
    "kings-queens": ("Kings & Queens", "AncoraThemes", "1.1.16", "1.1.17"),
    "ludos-paradise": ("Ludos Paradise", "AncoraThemes", "2.1.3", "2.1.4"),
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
