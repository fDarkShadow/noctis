#!/usr/bin/env python3
"""Cost Calculator Builder PRO (CVE-2026-14900): vuln readme 4.0.3, patched 4.0.4, asset (no readme), libs (only bundled libraries), mixed (patched, unlisted library first), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("CCB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        base = "/wp-content/plugins/cost-calculator-builder-pro/"
        if u.path == base + "readme.txt" and MODE in ("vuln", "patched", "other"):
            name = "Some Other Plugin" if MODE == "other" else "Cost Calculator Builder PRO"
            ver = "4.0.4" if MODE == "patched" else "4.0.3"
            self._send(200, "=== %s ===\nStable tag: %s\n" % (name, ver), "text/plain")
        elif u.path == "/" and MODE in ("asset", "libs", "patched_asset", "mixed"):
            ver = "4.0.4" if MODE == "patched_asset" else "4.0.3"
            tags = '<script src="%sfrontend/dist/vue.min.js?ver=2.7.0"></script>\n<link href="%sassets/css/select2.min.css?ver=4.0.0">\n' % (base, base)
            if MODE == "mixed":
                ver = "4.0.4"
                tags += '<script src="%sfrontend/dist/leaflet.js?ver=1.9.4"></script>\n<script src="%sfrontend/dist/old.js?ver=3.0.0"></script>\n' % (base, base)
            if MODE != "libs":
                tags += '<script src="%sfrontend/dist/bundle.js?ver=%s"></script>\n' % (base, ver)
            self._send(200, "<html><head>%s</head></html>" % tags)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
