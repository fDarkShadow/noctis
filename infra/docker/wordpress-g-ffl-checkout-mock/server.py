#!/usr/bin/env python3
"""g-FFL Checkout version files (CVE-2025-68001). GFFL_MODE: vuln (2.1.0) | patched (2.1.1).
GFFL_VARIANT: assets (readme blocked, version on the home page stylesheet), other (another product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GFFL_MODE", "patched")
VARIANT = os.environ.get("GFFL_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        base = "/wp-content/plugins/g-ffl-checkout/"
        ver = "2.1.0" if MODE == "vuln" else "2.1.1"
        if self.path == base + "README.txt" and VARIANT != "assets":
            title = "Another Plugin" if VARIANT == "other" else "g-FFL Checkout"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, ver), "text/plain")
        if self.path == "/" and VARIANT == "assets":
            return self._send(200, "<link href='%spublic/css/ffl-document-upload.css?ver=%s' media='all' />" % (base, ver))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
