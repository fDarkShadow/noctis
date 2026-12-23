#!/usr/bin/env python3
"""WordPress + Aimogen Pro mock (CVE-2026-15982). MOCK_MODE: vuln (readme 2.8.4), patched (readme 2.8.5),
asset (no readme, assets at 2.8.0 on the home page), asset_patched (assets at 2.8.5),
libs (no readme, only bundled library assets), other (another plugin)."""
import os
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")))

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/wp-content/plugins/aimogen-pro/readme.txt" and MODE in ("vuln", "patched"):
            version = "2.8.4" if MODE == "vuln" else "2.8.5"
            return self._send(200, "=== Aimogen Pro - AI Content Writer ===\nStable tag: %s\n" % version, "text/plain")
        if path == "/":
            base = "/wp-content/plugins/aiomatic-automatic-ai-content-writer/"
            assets = {
                "asset": [base + "scripts/forms-front.js?ver=2.8.0"],
                "asset_patched": [base + "res/unlisted-widget/widget.js?ver=1.0.0", base + "scripts/forms-front.js?ver=2.8.5"],
                "libs": [base + "js/swiper.min.js?ver=2.0.1", base + "res/select2/select2.js?ver=1.0.0",
                         base + "styles/form-front.css?ver=6.8.1"],
                "other": ["/wp-content/plugins/other-plugin/app.js?ver=2.8.0"],
            }.get(MODE, [])
            tags = "".join('<script src="%s"></script>' % a for a in assets)
            return self._send(200, "<html><head>%s</head><body>blog</body></html>" % tags, "text/html")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
