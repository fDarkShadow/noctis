#!/usr/bin/env python3
"""WordPress mock for Team Showcase, the Drone and Neom Blog themes, Off-Canvas Sidebars and Ultimate Reviews
(MOCK_PRODUCT). MOCK_VARIANT: other (another product under the same path), assets / libs (Team Showcase without a
readme), noreflect (Ultimate Reviews with no page showing the author link)."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "urp")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# version file, vulnerable version, patched version
PRODUCTS = {
    "team": ("/wp-content/plugins/team-showcase-cm/readme.txt", "25.04.02", "25.05.13"),
    "drone": ("/wp-content/themes/drone/style.css", "1.40", "1.41"),
    "neom": ("/wp-content/themes/neom-blog/style.css", "0.0.9", "0.1.0"),
    "ocs": ("/wp-content/plugins/off-canvas-sidebars/readme.txt", "0.5.8.4", "0.5.8.5"),
    "urp": ("/wp-content/plugins/ultimate-reviews/readme.txt", "3.2.14", "3.2.15"),
}
FILE, OLD, NEW = PRODUCTS[PRODUCT]
VERSION = OLD if VULN else NEW
OTHER = VARIANT == "other"


def version_file():
    if PRODUCT == "drone":
        name, author = ("Drone Media", "Someone") if OTHER else ("Drone", "ApusTheme")
        return "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n" % (name, author, VERSION)
    if PRODUCT == "neom":
        name = "Neom Blogger" if OTHER else "Neom Blog"
        return "/*\nTheme Name: %s\nAuthor: awplife\nVersion: %s\nRequires PHP: 5.6\n*/\n" % (name, VERSION)
    name = {"team": "Team Showcase", "ocs": "Off-Canvas Sidebars & Menus (Slidebars)",
            "urp": "Ultimate Reviews"}[PRODUCT]
    if OTHER:
        name = "Another Plugin"
    return "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Update\n" % (name, VERSION, VERSION)


def home():
    head = ('<meta name="generator" content="WordPress 6.8.1" />'
            '<link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.8.1">')
    if PRODUCT == "team" and VARIANT in ("assets", "libs"):
        base = "/wp-content/plugins/team-showcase-cm"
        head += '<link href="%s/css/normalize.css?ver=3.0.2">' % base
        head += '<script src="%s/vendor/team-showcase.js?ver=2.0.1"></script>' % base
        head += '<link href="%s/css/team-showcase.min.css?ver=6.8.1">' % base
        # a file enqueued with a fixed number is not a release
        head += '<script src="%s/js/tshowcase.js?ver=1.0"></script>' % base
        if VARIANT == "assets":
            head += '<link href="%s/css/tshowcase.css?ver=%s">' % (base, VERSION)
    return "<html><head>%s</head><body><p>Home</p></body></html>" % head


def review_page(query):
    pairs = parse_qsl(query, keep_blank_values=True)
    link = "/review/great-thing/?"
    for key, value in pairs:
        link += "%s=%s&#038;" % (key, value)
    link += "review_author=Alice"
    if not VULN:
        link = link.replace("<", "").replace(">", "").replace("'", "&#039;")
    return ("<html><body><div class='ewd-urp-review-div'>By \n\t<a href='%s' >\n"
            "<span class='ewd-urp-author'>Alice</span></a></div></body></html>" % link)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):] or "/"
        query = dict(parse_qsl(url.query))
        if path == FILE and not (PRODUCT == "team" and VARIANT in ("assets", "libs")):
            return self._send(200, version_file(), "text/plain")
        reflecting = PRODUCT == "urp" and not VARIANT
        if path == "/" and "rest_route" in query:
            items = []
            if reflecting and query["rest_route"] == "/wp/v2/urp_review":
                items = [{"link": "http://%s%s/review/great-thing/" % (self.headers.get("Host"), PREFIX),
                          "title": "Great \U0001F600"}]
            # WordPress escapes slashes in JSON
            return self._send(200, json.dumps(items).replace("/", "\\/"), "application/json")
        if reflecting and path == "/review/great-thing/":
            return self._send(200, review_page(url.query))
        if path == "/":
            return self._send(200, home())
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
