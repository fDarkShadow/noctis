#!/usr/bin/env python3
import os
import re
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected releases; patched: fixed releases; subdir: affected Themify Folo installed as
# themify-folo under /blog; other: other products under the same folders; echo: a page that echoes any
# query value but is not SimplyRETS; sr_blocked: affected SimplyRETS whose listing page shows no title.
MODE = os.environ.get("LOT6157_MODE", "patched")
FIXED = MODE == "patched"
PLUGINS = "/wp-content/plugins/"
THEMES = "/wp-content/themes/"
READMES = {
    "elite-video-player": ("Elite Video Player", "10.0.6", "10.0.5"),
    "activity-reactions-for-buddypress": ("Plugin Name ===\nActivity Reactions For Buddypress\n=== ", "1.0.23", "1.0.22"),
    "billplz-for-contact-form-7": ("Billplz Addon for Contact Form 7", "1.2.1", "1.2.0"),
    "simply-rets": ("SimplyRETS Real Estate IDX", "3.2.3", "3.2.2"),
}
SPAN = "<span style='background-color:transparent;padding:0px;'>  <small>    <i> </i>  </small></span>"


def readme(slug):
    name, fixed, vulnerable = READMES[slug]
    return "=== %s ===\nStable tag: %s\n" % (name, fixed if FIXED else vulnerable)


def listing(query):
    title = query.get("listing_title", [""])[0]
    if MODE == "echo":
        return "<h1>%s</h1>" % title
    if MODE == "sr_blocked":
        return "<p>Listing</p>"
    if MODE != "vuln":
        return "<h1>%s</h1>" % escape(re.sub(r"<[^>]*>", "", title))
    return "<h1>%s %s</h1>" % (title, SPAN)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if path == "/" and "sr-listings" in query:
            return self._send(200, "<p>Welcome</p>" if MODE == "other" else listing(query))
        if path == "/":
            return self._send(200, "<p>Welcome</p>")
        if MODE == "subdir":
            if path == "/blog" + THEMES + "themify-folo/style.css":
                return self._send(200, "/*\nTheme Name: Folo\nVersion: 1.9.6\n*/\n", "text/css")
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(404, "Not found")
        if path.startswith(PLUGINS) and path.endswith("/readme.txt"):
            slug = path[len(PLUGINS):-len("/readme.txt")]
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            if slug in READMES:
                return self._send(200, readme(slug), "text/plain")
        if path == THEMES + "folo/style.css":
            if MODE == "other":
                return self._send(200, "/*\nTheme Name: Folio Grid\nVersion: 1.0\n*/\n", "text/css")
            return self._send(200, "/*\nTheme Name: Themify Folo\nVersion: %s\n*/\n" % ("1.9.7" if FIXED else "1.9.6"), "text/css")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
