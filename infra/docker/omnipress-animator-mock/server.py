#!/usr/bin/env python3
"""WordPress mock for the version feeds of CVE-2024-49278, -49283, -49300, -49308 and -49309.

MOCK_PRODUCT: omnipress | curcy | hmenu | animator | digitally
MOCK_VERSION: announced release
MOCK_MODE:    readme | trunk (lagging stable tag, newest changelog heading is MOCK_VERSION)
              | lagging (stable tag 0.9, newest heading is MOCK_FIXED) | asset (home page links)
              | changelog | changelog_old (CURCY CHANGELOG.txt) | style (theme style.css)
              | libraries (hmenu: only bundled libraries and WordPress versions)
              | other (another product under the slug) | catchall (echoes every request)
MOCK_PREFIX mounts WordPress under a sub-directory.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "omnipress")
MODE = os.environ.get("MOCK_MODE", "readme")
VERSION = os.environ.get("MOCK_VERSION", "1.0.0")
FIXED = os.environ.get("MOCK_FIXED", VERSION)
PREFIX = os.environ.get("MOCK_PREFIX", "")

READMES = {
    "omnipress": ("omnipress", "Omnipress"),
    "animator": ("scroll-triggered-animations", "Animator - Scroll Triggered Animations"),
}


def link(path, ver):
    return f"<link rel='stylesheet' href='http://wp.example{PREFIX}/wp-content/{path}?ver={ver}' />\n"


def home():
    if PRODUCT == "curcy":
        slug = "another-currency" if MODE == "other" else "woo-multi-currency"
        return link(f"plugins/{slug}/css/woo-multi-currency.min.css", VERSION) if MODE in ("asset", "other") else ""
    if PRODUCT == "hmenu":
        libs = (link("plugins/hmenu/_frontend/_css/font-awesome.min.css", "1.2.0")
                + link("plugins/hmenu/_frontend/_js/jquery.easing.min.js", "1.3")
                + link("plugins/hmenu/_frontend/_js/frontend.js", "6.7.1"))
        if MODE == "libraries":
            return libs
        slug = "other-menu" if MODE == "other" else "hmenu"
        return libs.replace("/hmenu/", f"/{slug}/") + link(f"plugins/{slug}/_frontend/_css/frontend.css", VERSION)
    return ""


def document(path):
    """Body served at `path` (relative to the WordPress root), or None."""
    if path == "/":
        return "<html><head>" + home() + "</head><body>Home</body></html>"
    if PRODUCT in READMES:
        slug, title = READMES[PRODUCT]
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            stable, newest = VERSION, VERSION
            if MODE == "trunk":
                stable = "0.9"
            if MODE == "lagging":
                stable, newest = "0.9", FIXED
            if MODE == "other":
                title = "Another Plugin"
            return f"=== {title} ===\nStable tag: {stable}\n\n== Changelog ==\n\n= {newest} =\n* Release\n"
    if PRODUCT == "curcy" and path == "/wp-content/plugins/woo-multi-currency/CHANGELOG.txt":
        if MODE == "changelog":
            return f"*** CURCY - Multi Currency for WooCommerce Changelog ***\n\n2024.11.09 - version {VERSION}\n- Fixed\n"
        if MODE == "changelog_old":
            return f"/**{VERSION} - 2022.01.26**/\n- Fixed: Deprecated is_ajax\n"
    if PRODUCT == "digitally" and path == "/wp-content/themes/digitally/style.css" and MODE in ("style", "other"):
        name = "Another Theme" if MODE == "other" else "Digitally"
        return f"/*\nTheme Name: {name}\nVersion: {VERSION}\n*/\nbody {{}}\n"
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, f"<html>Stable tag: {VERSION} {html.escape(unquote(self.path))}</html>", "text/html")
        path = urlsplit(self.path).path
        body = document(path[len(PREFIX):]) if path.startswith(PREFIX) else None
        if body is None:
            return self._send(404, "Not found")
        self._send(200, body, "text/html" if body.startswith("<html") else "text/plain; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
