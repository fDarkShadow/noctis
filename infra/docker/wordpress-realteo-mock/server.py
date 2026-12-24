#!/usr/bin/env python3
"""WordPress + Realteo mock (CVE-2025-2232). MOCK_MODE: vuln (readme 1.2.8), patched (readme 1.2.9),
asset (no readme, assets at 1.2.8 on the home page), asset_patched (assets at 1.2.9),
libs (no readme, only bundled library and core-versioned assets), other (another plugin)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
BASE = "/wp-content/plugins/realteo/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == BASE + "readme.txt" and MODE in ("vuln", "patched"):
            version = "1.2.8" if MODE == "vuln" else "1.2.9"
            return self._send(200, "=== Realteo ===\nStable tag: %s\n" % version)
        if path == "/":
            assets = {
                "asset": [BASE + "assets/js/realteo.frontend.js?ver=1.2.8"],
                "asset_patched": [BASE + "assets/js/select2.min.js?ver=1.0.0", BASE + "assets/js/realteo.frontend.js?ver=1.2.9"],
                "libs": [BASE + "assets/js/infobox.min.js?ver=1.1.13", BASE + "assets/js/mmenu.min.js?ver=1.0",
                         BASE + "assets/js/swiper.min.js?ver=1.0.1", BASE + "assets/select2/select2.js?ver=1.0.0",
                         BASE + "assets/css/style.css?ver=6.8.1"],
                "other": ["/wp-content/plugins/other-plugin/app.js?ver=1.2.8"],
            }.get(MODE, [])
            tags = "".join('<script src="%s"></script>' % a for a in assets)
            return self._send(200, "<html><head>%s</head><body>blog</body></html>" % tags, "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
