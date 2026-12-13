#!/usr/bin/env python3
"""FancyBox for WordPress readme mock (CVE-2015-1494).

FB_MODE: vuln (Stable tag 3.0.2) | patched (3.0.3)
FB_VERSION: override the Stable tag
FB_BASE: WordPress base path, default "" (web root)
FB_STYLE: "plugin" (default) real readme | "generic" a 200 page without the plugin title that still
          prints a Stable tag line - must stay clean
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FB_MODE", "patched")
VERSION = os.environ.get("FB_VERSION") or ("3.0.2" if MODE == "vuln" else "3.0.3")
BASE = os.environ.get("FB_BASE", "").rstrip("/")
STYLE = os.environ.get("FB_STYLE", "plugin")
README = BASE + "/wp-content/plugins/fancybox-for-wordpress/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if STYLE == "generic":
            self._send(200, "Some plugin\nStable tag: %s\n" % VERSION)
        elif path == README:
            self._send(200, "=== FancyBox for WordPress ===\nContributors: moskis\nTags: fancybox, lightbox\n"
                            "Requires at least: 3.0\nTested up to: 4.1\nStable tag: %s\n\n"
                            "Integrates FancyBox into WordPress.\n" % VERSION)
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
