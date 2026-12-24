#!/usr/bin/env python3
"""Formality upload script and readme, plus four theme stylesheets. MOCK_MODE: <mode>-<product>."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, urlsplit
from mocklib import serve

MODE, _, PRODUCT = os.environ.get("MOCK_MODE", "patched-formality").partition("-")

# slug, theme name, affected version, fixed version
THEMES = {
    "cookandmeal": ("cookandmeal", "Cook&Meal", "1.2.3", "1.2.4"),
    "caliris": ("caliris-wp", "Caliris", "1.5", "1.6"),
    "cena": ("cena", "Cena Store", "2.11.26", "2.11.27"),
    "kinsley": ("kinsley", "Kinsley", "3.4.4", "3.4.5"),
}
SCRIPT = "/wp-content/uploads/formality/storage/download.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", location=None):
        body = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _login(self):
        self._send(302, "", location="/wp-login.php?redirect_to=%s&reauth=1" % quote(self.path, safe=""))

    def do_GET(self):
        url = urlsplit(self.path)
        if PRODUCT == "formality":
            return self._formality(url)
        slug, name, old, new = THEMES[PRODUCT]
        if url.path != "/wp-content/themes/%s/style.css" % slug:
            return self._send(404, "Not found")
        if MODE == "other":
            name = "Another " + name
        version = new if MODE == "patched" else old
        self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (name, version), "text/css")

    def _formality(self, url):
        if MODE == "catchall":
            # Sends every request to the login form.
            return self._login()
        if url.path == "/wp-content/plugins/formality/readme.txt":
            title = "Another Forms" if MODE == "other" else "Formality"
            version = "1.5.10" if MODE == "patched" else "1.5.9"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version))
        if url.path != SCRIPT or MODE in ("noscript", "other"):
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._login()
        wproot = parse_qs(url.query).get("wproot", [""])[0]
        if wproot == "../../../..":
            return self._login()
        self._send(200, "404 &#8212; WP not found.", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
