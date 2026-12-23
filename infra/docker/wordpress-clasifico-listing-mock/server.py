#!/usr/bin/env python3
"""Clasifico Listing version mock (CVE-2025-12882).

CLASIFICO_MODE
  vuln     readme announces 2.0
  patched  readme announces 2.1
  asset    no readme, plugin asset ?ver=2.0 on the home page
  libs     no readme, only bundled libraries and a WordPress version on the home page
  other    another plugin's readme under the same path
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("CLASIFICO_MODE", "patched")
BASE = "/wp-content/plugins/clasifico-listing/"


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
            name = "Another Plugin" if MODE == "other" else "Clasifico Listing"
            self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "2.1" if MODE == "patched" else "2.0"), "text/plain")
        elif path == "/" and MODE == "asset":
            self._send(200, '<link href="%sassets/css/clasifico-listing.css?ver=2.0" rel="stylesheet">' % BASE)
        elif path == "/" and MODE == "libs":
            self._send(200, '<script src="%sassets/js/swiper.min.js?ver=1.8.0"></script>'
                            '<script src="%sassets/vendor/select2/select2.js?ver=2.0.1"></script>'
                            '<link href="%sassets/css/style.css?ver=6.8.1" rel="stylesheet">' % (BASE, BASE, BASE))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
