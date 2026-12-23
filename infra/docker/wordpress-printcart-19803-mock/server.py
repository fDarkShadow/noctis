#!/usr/bin/env python3
"""Printcart product designer (CVE-2026-19803). Modes: vuln (2.13.2), patched (2.15.0), noreadme (2.13.2, readme
removed, version in the home page assets), libs (no readme, only bundled libraries in the page), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PRINTCART19803_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        version = "2.15.0" if MODE == "patched" else "2.13.2"
        if self.path == "/wp-content/plugins/printcart-integration/readme.txt":
            if MODE in ("noreadme", "libs"):
                return self._send(404, "Not found")
            name = "Some Other Designer" if MODE == "other" else "Printcart Store - Web to Print Product Designer"
            return self._send(200, "=== %s ===\nContributors: printcart\nStable tag: %s\n" % (name, version))
        if self.path == "/":
            assets = "http://site.example/wp-content/plugins/printcart-integration/assets/"
            page = '<html><script src="%slibs/angular-1.6.9.min.js?ver=1.6.9"></script>' % assets
            page += '<script src="%slibs/favico.min.js?ver=0.3.10"></script>' % assets
            if MODE in ("vuln", "noreadme", "patched"):
                page += '<link href="%scss/nbdesigner.css?ver=%s" rel="stylesheet">' % (assets, version)
            return self._send(200, page + "</html>", "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
