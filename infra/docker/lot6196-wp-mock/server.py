#!/usr/bin/env python3
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected releases; patched: fixed releases; subdir: affected, installed under /blog; other:
# other products in the same folders; echo: any page writes every query value back; no_form: affected
# releases whose pages print no search form.
MODE = os.environ.get("LOT6196_MODE", "patched")
FIXED = MODE == "patched"
PLUGINS = "/wp-content/plugins/"


def readme(slug):
    if slug == "syndicate-out":
        version = "0.9.1" if FIXED else "0.9"
        return ("=== Plugin Name ===\nContributors: ConfuzzledDuck\nStable tag: %s\n\n"
                "Syndicate Out syndicates posts to another blog.\n" % version)
    if slug == "total-donations":
        version = "3.0.9" if FIXED else "3.0.8"
        # The real readme's Stable tag is not the plugin version.
        return ("=== Total Donations ===\nStable tag: 4.3\n\n== Changelog ==\n\n= [%s] - 2020-07-24 =\n\n"
                "* Update.\n\n= [3.0.1] - 2020-07-01 =\n" % version)
    title, affected, fixed = {
        "bp-messages-tool": ("BP Messages Tool", "2.2", "2.3"),
        "control-listings": ("Control Listings - Classifieds Ads Directory Portal Manager", "1.0.4.1", "1.0.7"),
        "tayori": ("Tayori Form Plugin", "1.2.9", "1.2.10"),
    }[slug]
    return "=== %s ===\nStable tag: %s\n" % (title, fixed if FIXED else affected)


SLUGS = ("syndicate-out", "total-donations", "bp-messages-tool", "control-listings", "tayori")


def magic_quotes(value):
    return value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')


def search_form(query):
    value = magic_quotes(query.get("terms", [""])[0])
    if FIXED:
        value = escape(value)
    return ('<html><body>\n<input type="text" name="terms" value="%s" id="listingSearchInput" '
            'class="form-control" />\n</body></html>' % value)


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
        if MODE == "echo":
            return self._send(200, "".join(v for values in query.values() for v in values))
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "Not found")
            path = path[len("/blog"):]
        if MODE == "other":
            if path.startswith(PLUGINS) and path.lower().endswith("/readme.txt"):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n", "text/plain")
            return self._send(404, "Not found")
        if path == "/":
            if MODE == "no_form":
                return self._send(200, "<html><body>Home</body></html>")
            return self._send(200, search_form(query))
        if path.startswith(PLUGINS):
            parts = path[len(PLUGINS):].split("/")
            if len(parts) == 2 and parts[0] in SLUGS and parts[1] == "readme.txt":
                return self._send(200, readme(parts[0]), "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
