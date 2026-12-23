#!/usr/bin/env python3
"""Divi Booster mock (CVE-2026-2626). DIVI_MODE: vuln (5.0.1), patched (5.0.2), asset (5.0.1 only in the home page), readme (5.0.1 only in readme.txt), asset_patched, libraries (other ?ver= assets only) or absent."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DIVI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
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
        version = "5.0.2" if MODE in ("patched", "asset_patched") else "5.0.1"
        base = "/wp-content/plugins/divi-booster/"
        if MODE in ("vuln", "patched") and path == base + "changelog.txt":
            return self._send(200, "\ufeff= %s (4 Feb 2026) =\n* Additional error handling for Divi modules\n\n= 5.0 (7 Jan 2026) =\n* Divi 5 compatibility\n" % version)
        if MODE == "readme" and path == base + "readme.txt":
            return self._send(200, "=== Divi Booster ===\nContributors: danmossop\nStable tag: %s\n" % version)
        if path == "/":
            asset = "<link rel='stylesheet' id='dbdb-icons-socicon-css' href='http://x/wp-content/plugins/divi-booster/core/icons/socicon/style.min.css?ver=%s' media='all' />" % version
            libs = ("<link rel='stylesheet' id='swiper-css' href='/wp-content/plugins/divi-booster/core/lib/swiper.css?ver=4.5.0' />"
                    "<link rel='stylesheet' id='db121_socicons-css' href='/wp-content/plugins/divi-booster/core/fixes/126/icons.css?ver=4.8.2' />")
            body = asset if MODE in ("asset", "asset_patched") else libs if MODE == "libraries" else ""
            return self._send(200, "<html><head>%s</head><body>WordPress</body></html>" % body, "text/html")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
