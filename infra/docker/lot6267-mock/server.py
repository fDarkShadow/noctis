#!/usr/bin/env python3
"""Lot 6267: theme style.css files and the SweetDate Core plugin.
LOT6267_MODE: vuln | patched | other | subdir | echo | assets | libraries. LOT6267_LAST=1: last affected release."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LOT6267_MODE", "")
RELEASE = os.environ.get("LOT6267_RELEASE", "patched")
LAST = os.environ.get("LOT6267_LAST") == "1"
# slug: (theme name, last affected release, first release outside the range)
THEMES = {
    "grandcarrental": ("Grand Car Rental", "3.7", "3.8"),
    "artale": ("Artale", "2.2.2", "2.2.3"),
    "trendytravel": ("Trendy Travel", "6.8", "6.9"),
    "spalab": ("SpaLab", "7.1", "7.2"),
}
CORE = "/wp-content/plugins/sweetdate-core/"


def pick(last, outside):
    if LAST:
        return last
    return outside if RELEASE == "patched" else last


def core_version():
    if LAST:
        return "1.1.4"
    return "1.1.5" if RELEASE == "patched" else "1.1.2"


def route(path):
    if MODE == "subdir":
        if not path.startswith("/wordpress/"):
            return None
        path = path[len("/wordpress"):]
    if MODE == "echo":
        name = next((n for slug, (n, _, _) in THEMES.items() if f"/{slug}/" in path), "Home")
        return "text/html", f"<!DOCTYPE html><html><body>\nTheme Name: {name}\nVersion: 1.0\n=== SweetDate Core ===\nStable tag: 1.0\n</body></html>"
    for slug, (name, last, outside) in THEMES.items():
        if path == f"/wp-content/themes/{slug}/style.css":
            if MODE == "other":
                name = "Another Theme"
            return "text/css", f"/*\nTheme Name: {name}\nVersion: {pick(last, outside)}\n*/\n"
    if path == CORE + "readme.txt" and MODE == "other":
        return "text/plain", "=== Another Plugin ===\nStable tag: 1.0\n"
    if path == CORE + "readme.txt" and MODE not in ("assets", "libraries"):
        return "text/plain", f"=== SweetDate Core ===\nStable tag: {core_version()}\n"
    if path == "/":
        links = ""
        if MODE == "assets":
            links = f'<script src="{CORE}assets/js/frontend.js?ver={core_version()}"></script>'
        elif MODE == "libraries":
            links = (f'<script src="{CORE}assets/vendor/swiper/swiper.min.js?ver=1.0.1"></script>'
                     f'<script src="{CORE}assets/js/jquery.magnific-popup.min.js?ver=1.1.0"></script>'
                     f'<script src="{CORE}assets/js/jquery.fitvids.js?ver=1.1"></script>')
        return "text/html", f"<!DOCTYPE html><html><head>{links}</head><body>Home</body></html>"
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        hit = route(self.path.split("?")[0])
        if hit is None:
            return self._send(404, "Not found")
        self._send(200, hit[1], hit[0])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
