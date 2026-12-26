#!/usr/bin/env python3
"""WordPress with WooEvents, for CVE-2024-8671. Modes: vuln (4.1.2), patched (4.1.3), assets (no readme,
4.1.2 in the asset URLs), libsonly (only bundled libraries), other (another plugin's readme)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WOOEVENTS_MODE", "patched")
BASE = "/wp-content/plugins/woo-events/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == BASE + "readme.txt" and MODE in ("vuln", "patched", "other"):
            name = "Another Plugin" if MODE == "other" else "WooEvents"
            ver = "4.1.3" if MODE == "patched" else "4.1.2"
            self._send(200, "=== %s ===\nContributors: ex\nStable tag: %s\n" % (name, ver), "text/plain")
        elif self.path == "/":
            tags = '<meta name="generator" content="WordPress 6.6.2" />'
            if MODE == "assets":
                tags += '<link href="%scss/style.css?ver=4.1.2" rel="stylesheet">' % BASE
            if MODE == "libsonly":
                tags += '<script src="%sjs/slick/slick.min.js?ver=1.8.1"></script>' % BASE
                tags += '<script src="%sjs/fullcalendar/core/main.min.js?ver=4.0.2"></script>' % BASE
                tags += '<link href="%slib/swiper/style.css?ver=3.4.1" rel="stylesheet">' % BASE
            self._send(200, "<html><head>%s</head><body>Events</body></html>" % tags)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
