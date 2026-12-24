#!/usr/bin/env python3
"""Reveal Listing version mock (CVE-2025-6994).

REVEAL_MODE
  vuln     readme announces 3.3
  patched  readme announces 3.4
  asset    no readme, plugin asset ?ver=3.3 on the home page
  libs     no readme, only bundled libraries and a WordPress version on the home page
  newer    no readme, plugin asset ?ver=4.0 next to a bundled library ?ver=1.0.3
  other    another plugin's readme under the same path
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("REVEAL_MODE", "patched")
BASE = "/wp-content/plugins/reveal-listing/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == BASE + "readme.txt" and MODE in ("vuln", "patched", "other"):
            name = "Another Plugin" if MODE == "other" else "Reveal Listing"
            self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "3.4" if MODE == "patched" else "3.3"), "text/plain")
        elif path == "/" and MODE == "asset":
            self._send(200, '<link href="%sassets/css/reveal-listing.css?ver=3.3" rel="stylesheet">' % BASE)
        elif path == "/" and MODE == "newer":
            self._send(200, '<link href="%sassets/css/reveal-listing.css?ver=4.0" rel="stylesheet">'
                            '<script src="%sassets/js/map-cluster.js?ver=1.0.3"></script>' % (BASE, BASE))
        elif path == "/" and MODE == "libs":
            self._send(200, '<script src="%sassets/js/swiper.min.js?ver=1.8.0"></script>'
                            '<script src="%sassets/vendor/select2/select2.js?ver=2.0.1"></script>'
                            '<link href="%sassets/css/style.css?ver=6.8.1" rel="stylesheet">' % (BASE, BASE, BASE))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
