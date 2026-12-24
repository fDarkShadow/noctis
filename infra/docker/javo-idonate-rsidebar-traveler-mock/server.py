#!/usr/bin/env python3
"""WordPress version pages: Javo Core, IDonatePro, Traveler theme, Responsive Sidebar."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "javo")
VERSION = os.environ.get("MOCK_VERSION", "")
# readme (default) | assets (no readme) | libs (only bundled libraries) | other (another product)
VARIANT = os.environ.get("MOCK_VARIANT", "readme")

PLUGINS = {
    "javo": ("javo-core", "Javo Core", "assets/js/javo-core.js"),
    "idonate": ("idonate-pro", "IDonatePro", "assets/js/idonate-public.js"),
    "sidebar": ("responsive-sidebar", "Responsive Sidebar", None),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if PRODUCT == "traveler":
            if path == "/wp-content/themes/traveler/style.css":
                name, author = ("Traveler Blog", "Someone") if VARIANT == "other" else ("Traveler", "ShineTheme")
                return self._send(200, f"/*\nTheme Name: {name}\nAuthor: {author}\nVersion: {VERSION}\n*/\n", "text/css")
            return self._send(404, "Not found")
        slug, title, asset = PLUGINS[PRODUCT]
        if VARIANT == "other":
            title = "Other Plugin"
        if path == f"/wp-content/plugins/{slug}/readme.txt" and VARIANT in ("readme", "other"):
            return self._send(200, f"=== {title} ===\nStable tag: {VERSION}\n")
        if path == "/":
            html = '<meta name="generator" content="WordPress 6.6.2">'
            if VARIANT == "assets" and asset:
                html += f'<script src="/wp-content/plugins/{slug}/{asset}?ver={VERSION}"></script>'
            if VARIANT == "libs":
                html += f'<script src="/wp-content/plugins/{slug}/assets/vendor/swiper/swiper.min.js?ver=1.0.0.1"></script>'
                html += f'<script src="/wp-content/plugins/{slug}/dist/raphael.min.js?ver=1.0.0.0"></script>'
                if PRODUCT == "idonate":
                    html += f'<script src="/wp-content/plugins/{slug}/assets/js/idonate.js?ver=1.0.0"></script>'
            return self._send(200, f"<html><head>{html}</head></html>", "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
