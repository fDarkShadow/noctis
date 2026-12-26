#!/usr/bin/env python3
"""WordPress + File Manager Pro mock (CVE-2024-8746).

FMP_MODE: vuln (readme 8.3.9), patched (readme 8.3.10, one stale 8.3.4 asset), asset (no readme, asset 8.3.4), asset-patched (asset 8.3.10),
libs (no readme, only bundled libraries with 8.x versions), other (no plugin).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FMP_MODE", "patched")
P = "/wp-content/plugins/wp-file-manager-pro/"
ASSETS = {
    "asset": ["js/fm_custom.js?ver=8.3.4"],
    "patched": ["js/fm_custom.js?ver=8.3.4"],
    "asset-patched": ["js/fm_custom.js?ver=8.3.10"],
    "libs": ["lib/jquery/jquery-ui.min.js?ver=8.1.0", "lib/codemirror/codemirror.js?ver=8.0.0", "js/elfinder.min.js?ver=8.2.1"],
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        version = {"vuln": "8.3.9", "patched": "8.3.10"}.get(MODE)
        if self.path == P + "readme.txt" and version:
            return self._send(200, "=== File Manager Pro ===\nStable tag: %s\n" % version, "text/plain")
        if self.path == "/":
            tags = "".join('<script src="%s%s"></script>' % (P, a) for a in ASSETS.get(MODE, []))
            return self._send(200, "<html><head>%s</head><body>blog</body></html>" % tags)
        self._send(404, "Not found")

    def do_POST(self):
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
