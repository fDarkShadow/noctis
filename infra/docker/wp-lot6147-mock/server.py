#!/usr/bin/env python3
"""Mock of five WordPress plugins (PRODUCT): series, fancybox, backwp, termine, wall, other.

LOT6147_MODE=vuln serves a release affected by the flaw, patched one that is not (for the plugins with no fixed
release: a site without the plugin; for WP Wall: a script that escapes the page number). PREFIX installs
WordPress in a subdirectory. VIEW=home hides the readme, VIEW=readme hides the home page traces,
VIEW=blocked (WP Wall) refuses the plugin script.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6147_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")
PREFIX = os.environ.get("PREFIX", "")
VIEW = os.environ.get("VIEW", "")

SLUGS = {"series": "simple-post-series", "fancybox": "fancybox-plus", "backwp": "backwp",
         "termine": "evangtermine", "wall": "wp-wall"}
# Plugins without a fixed release: the clean host simply does not have them.
REMOVED = {"series", "fancybox", "backwp"}

READMES = {
    "series": "\ufeff=== Plugin Name ===\nContributors: chaozh\nStable tag: 2.4.4\n\n**simple-post-series**\n",
    "fancybox": "=== Fancybox Plus ===\nContributors: puzich\nStable tag: 1.0.1\n",
    "backwp": "=== Plugin Name ===\nContributors: Darell Sun\nTags: backup\nStable tag: 1.1\n\nBackup your site.\n",
    "termine": "=== Evangelische Termine ===\nContributors: regibaer\nStable tag: %s\n" % ("3.3" if VULN else "3.4"),
    "wall": "=== WP Wall ===\nContributors: freediver\nStable tag: trunk\n",
}


def home():
    head = '<link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.6.2">'
    base = "%s/wp-content/plugins/%s" % (PREFIX, SLUGS.get(PRODUCT, ""))
    if VIEW != "readme" and not (PRODUCT in REMOVED and not VULN):
        if PRODUCT == "series":
            head += '<script src="%s/autohide.js?ver=2.4"></script>' % base
        if PRODUCT == "fancybox":
            head += '<link rel="stylesheet" href="%s/css/style.css?ver=1.0.1">' % base
    return "<!DOCTYPE html><html><head>%s</head><body>Welcome</body></html>" % head


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == "/":
            return self._send(200, home())
        present = PRODUCT in SLUGS and not (PRODUCT in REMOVED and not VULN)
        if PRODUCT == "other":
            # Another product answering every plugin path with its own readme and echoing script.
            if re.fullmatch(r"/wp-content/plugins/[^/]+/readme\.txt", path):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            if path.endswith(".php"):
                page = parse_qs(url.query).get("refresh", [""])[0]
                return self._send(200, "<p>%s</p>" % page)
        if present and VIEW != "home" and path == "/wp-content/plugins/%s/readme.txt" % SLUGS[PRODUCT]:
            return self._send(200, READMES[PRODUCT], "text/plain")
        if PRODUCT == "wall" and path == "/wp-content/plugins/wp-wall/wp-wall-ajax.php":
            if VIEW == "blocked":
                return self._send(403, "Forbidden")
            page = parse_qs(url.query).get("refresh", ["1"])[0]
            # WordPress slashes $_GET; the fixed handler escapes for the attribute.
            value = page.replace('"', '\\"') if VULN else html.escape(page)
            return self._send(200, '<input type="hidden" name="wallpage" id="wallpage" value="%s" />' % value)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
