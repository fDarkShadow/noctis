#!/usr/bin/env python3
"""WordPress with King Addons for noctis. KING_VERSION sets the readme version; KING_MODE=other serves another plugin."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("KING_MODE", "patched")  # vuln, patched, other


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        base = os.environ.get("KING_BASE", "")
        if urlsplit(self.path).path == base + "/wp-content/plugins/king-addons/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "King Addons for Elementor"
            ver = os.environ.get("KING_VERSION") or ("51.1.35" if MODE == "patched" else "51.1.14")
            return self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n" % (name, ver))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
