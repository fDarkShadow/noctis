#!/usr/bin/env python3
"""Mock for five WordPress plugin feeds. PRODUCT picks the plugin, LAB_MODE is vuln or patched.
Variants: OTHER=1 (the slug serves another plugin's readme), NO_PROBE=1 (affected release whose route or log folder
does not answer), ASSET=1 (no readme.txt, the version shows on a home page asset), LIBS=1 (no readme.txt, the home
page only loads bundled libraries of the plugin)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "ek")
VULN = os.environ.get("LAB_MODE", "patched") == "vuln"
OTHER = os.environ.get("OTHER") == "1"
NO_PROBE = os.environ.get("NO_PROBE") == "1"
ASSET = os.environ.get("ASSET") == "1"
LIBS = os.environ.get("LIBS") == "1"

# slug, readme title, vulnerable release, fixed release
PLUGINS = {
    "ek": ("elementskit-lite", "ElementsKit Elementor addons", "3.1.4", "3.2.0"),
    "ekdraft": ("elementskit-lite", "ElementsKit Elementor addons", "3.2.0", "3.2.1"),
    "metform": ("metform", "MetForm - Contact Form for Elementor", "3.8.8", "3.8.9"),
    "mswidgets": ("masterstudy-elementor-widgets", "MasterStudy Elementor Widgets", "1.2.2", "1.2.3"),
    "trustedlogin": ("trustedlogin-connector", "TrustedLogin Connector", "1.1.0", "1.1.1"),
}
SLUG, TITLE, OLD, NEW = PLUGINS[PRODUCT]
VERSION = OLD if VULN else NEW
BASE = "/wp-content/plugins/" + SLUG + "/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if url.path == BASE + "readme.txt" and not ASSET and not LIBS:
            title = "Some Other Plugin" if OTHER else TITLE
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, VERSION), "text/plain")
        if url.path == "/" and PRODUCT == "mswidgets" and (ASSET or LIBS):
            tags = '<script src="%sassets/js/swiper.min.js?ver=1.0.0"></script>' % BASE
            if ASSET:
                tags += '<link href="%sassets/css/widgets.css?ver=%s" rel="stylesheet">' % (BASE, VERSION)
            # WordPress appends its own version to assets enqueued without one
            tags += '<meta name="generator" content="WordPress 6.5.3">'
            tags += '<script src="%sassets/js/front.js?ver=6.5.3"></script>' % BASE
            return self._send(200, "<html><head>%s</head></html>" % tags)
        if PRODUCT == "ek" and route.startswith("/elementskit/v1/dynamic-content/content_editor/") and not NO_PROBE:
            try:
                key = json.loads(raw or b"{}").get("key", "")
            except ValueError:
                key = ""
            if not VULN:
                return self._send(500, "You are not allowed to access this page.")
            # a title that is over-long and not UTF-8 is refused by the database, so the redirect points at post 0
            post = 0 if len(key) > 65535 and "type=%FF" in url.query else 7
            return self._send(302, "", headers=[("Location", "/wp-admin/post.php?post=%d&action=elementor" % post)])
        if url.path == "/wp-content/uploads/trustedlogin-logs/" and PRODUCT == "trustedlogin":
            if VULN and not NO_PROBE and not OTHER:
                return self._send(200, "<html><head><title>Index of /wp-content/uploads/trustedlogin-logs</title></head>"
                                       '<body><a href="vendor-0123456789abcdef.log">vendor-0123456789abcdef.log</a>'
                                       "</body></html>")
            return self._send(200, "<!-- Silence is golden. -->")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
