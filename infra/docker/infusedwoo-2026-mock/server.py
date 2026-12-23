#!/usr/bin/env python3
"""WordPress with InfusedWoo Pro 5.1.2 (vuln) or 5.1.3 (patched), readme.txt and versioned front-end asset.
INFUSEDWOO_VARIANT: assets (no readme), core (asset carries the WordPress version), libs (bundled library only),
other (another plugin's readme)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = "5.1.2" if os.environ.get("INFUSEDWOO_MODE", "patched") == "vuln" else "5.1.3"
VARIANT = os.environ.get("INFUSEDWOO_VARIANT", "")
PREFIX = os.environ.get("INFUSEDWOO_PREFIX", "")
BASE = "/wp-content/plugins/infusedwooPRO/"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == PREFIX + BASE + "readme.txt" and VARIANT in ("", "other"):
            name = "Other Plugin" if VARIANT == "other" else "InfusedWoo Pro"
            return self._send(200, "=== %s ===\nContributors: mock\nStable tag: %s\n" % (name, VERSION), "text/plain")
        if path == PREFIX + "/":
            core = "5.1.1" if VARIANT == "core" else "6.6.2"
            asset = {"core": "assets/front.js?ver=5.1.1", "libs": "assets/select2.min.js?ver=4.0.13",
                     "other": "", "": "assets/front.js?ver=" + VERSION}.get(VARIANT, "assets/front.js?ver=" + VERSION)
            tag = '<script src="%s%s%s"></script>' % (PREFIX, BASE, asset) if asset else ""
            return self._send(200, '<!DOCTYPE html><html><head><link href="%s/wp-includes/css/style.min.css?ver=%s">%s</head></html>'
                              % (PREFIX, core, tag), "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
