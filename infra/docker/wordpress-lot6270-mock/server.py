#!/usr/bin/env python3
"""WordPress mock for the NEX-Forms, Prestige, Oyster and SOHO version tests.
APP_MODE = <vuln|patched|other|othername>_<nexforms|prestige|oyster|soho>; APP_PREFIX mounts WordPress in a sub-folder."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

STATE, PRODUCT = os.environ.get("APP_MODE", "patched_nexforms").split("_", 1)
PREFIX = os.environ.get("APP_PREFIX", "")

VERSIONS = {"nexforms": ("9.1.7", "9.1.8"), "prestige": ("1.3.6.3", "1.4.1"),
            "oyster": ("4.4.3", "4.4.4"), "soho": ("3.0.3", "3.0.4")}
THEMES = {"prestige": ("Prestige", "Jthemes"), "oyster": ("Oyster", "GT3themes"), "soho": ("SOHO", "GT3themes")}


def page():
    old, new = VERSIONS[PRODUCT]
    version = new if STATE == "patched" else old
    if PRODUCT == "nexforms":
        title = "Other Forms" if STATE == "other" else "NEX-Forms - Ultimate Forms Plugin for WordPress"
        path = "/wp-content/plugins/nex-forms-express-wp-form-builder/readme.txt"
        body = "=== %s ===\nRequires at least: 5.3\nStable tag: %s\n" % (title, version)
    else:
        name, author = THEMES[PRODUCT]
        if STATE == "other":
            author = "Somebody Else"
        if STATE == "othername":
            name = "Another Theme"
        path = "/wp-content/themes/%s/style.css" % PRODUCT
        body = "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n" % (name, author, version)
    return PREFIX + path, body


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, body = page()
        if self.path.split("?")[0] == path:
            self._send(200, body)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
