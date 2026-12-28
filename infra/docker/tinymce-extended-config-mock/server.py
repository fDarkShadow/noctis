#!/usr/bin/env python3
"""WordPress TinyMCE Extended Config mock (CVE-2025-23439).

The plugin ships no readme.txt: the feed identifies release 0.1.0 by the bytes of its
screenshot-1.png. TMEC_MODE=vuln serves that file (from the official wordpress.org 0.1.0 package);
patched serves a different PNG at the same path. TMEC_PREFIX moves WordPress to a subdirectory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("TMEC_MODE", "patched") == "vuln"
PATH = os.environ.get("TMEC_PREFIX", "") + "/wp-content/plugins/tinymce-extended-config/screenshot-1.png"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?", 1)[0] != PATH:
            return self._send(404, b"Not found", "text/plain")
        if VULN_MODE:
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "screenshot-1.png"), "rb") as f:
                return self._send(200, f.read(), "image/png")
        self._send(200, b"\x89PNG\r\n\x1a\nanother image", "image/png")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
