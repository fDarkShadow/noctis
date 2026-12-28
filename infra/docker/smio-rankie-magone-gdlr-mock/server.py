#!/usr/bin/env python3
"""WordPress files of Smart Notification, Rankie, MagOne, Goodlayers Hostel and Goodlayers Hotel.

WP_PRODUCT picks the plugin or theme, WP_VERSION its version. WP_VARIANT: "" serves the version file and the home page
assets; "noreadme" serves only the home page assets; "other" is another product under the same folder;
"mention" has no version file and a home page that only names the plugin folder in its text.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "")
VARIANT = os.environ.get("WP_VARIANT", "")
VERSION = os.environ.get("WP_VERSION", "")

TITLES = {
    "smio-push-notification": "SMIO Push Notification",
    "valvepress-rankie": "Rankie",
    "gdlr-hostel": "Goodlayers Hostel",
    "gdlr-hotel": "Goodlayers Hotel",
}


def version_file(path):
    if VARIANT in ("noreadme", "mention"):
        return None
    if PRODUCT == "magone" and path == "/wp-content/themes/magone/style.css":
        name, vendor = ("Other", "Someone") if VARIANT == "other" else ("MagOne", "Sneeit")
        return f"/*\nTheme Name: {name}\nAuthor: {vendor}\nVersion: {VERSION}\nText Domain: {name.lower()}\n*/\n"
    if PRODUCT in TITLES and path == f"/wp-content/plugins/{PRODUCT}/readme.txt":
        title = "Another Plugin" if VARIANT == "other" else TITLES[PRODUCT]
        return f"=== {title} ===\nContributors: vendor\nStable tag: {VERSION}\n\n== Changelog ==\n= {VERSION} =\n"
    return None


def home():
    folder = f"/wp-content/plugins/{PRODUCT}/"
    if VARIANT == "other":
        head = '<link rel="stylesheet" href="/wp-content/plugins/another-plugin/style.css?ver=6.8">'
        body = "Welcome"
    elif VARIANT == "mention":
        head = '<link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.8">'
        head += (f'<!-- <link href="{folder}old.css"> --><link rel="prefetch" href="{folder}next.css">'
                 f"<script>var s='<link href=\\\"{folder}in-string.css\\\">';</script>")
        body = f'Never expose {folder} <a href="{folder}">listing</a>'
    else:
        head = f'<link rel=stylesheet href={folder}{PRODUCT}.css?ver=6.8>'
        body = "Welcome"
    return f"<!DOCTYPE html><html><head>{head}</head><body>{body}</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        text = version_file(path)
        if text is not None:
            self._send(200, text, "text/plain; charset=UTF-8")
        elif path == "/" and PRODUCT != "magone":
            self._send(200, home(), "text/html; charset=UTF-8")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
