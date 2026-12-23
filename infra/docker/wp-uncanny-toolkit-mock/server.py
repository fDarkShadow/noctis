#!/usr/bin/env python3
"""WordPress site with the Uncanny Toolkit for LearnDash readme.

WP_MODE is vuln / patched / other (a site without the plugin); WP_VERSION overrides the announced version.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WP_MODE", "patched")
VERSION = os.environ.get("WP_VERSION") or ("3.8.2" if MODE == "vuln" else "3.8.3")
README = "/wp-content/plugins/uncanny-learndash-toolkit/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if MODE != "other" and urlsplit(self.path).path == README:
            code, ct = 200, "text/plain; charset=UTF-8"
            body = f"=== Uncanny Toolkit for LearnDash ===\nContributors: uncannyowl\nStable tag: {VERSION}\n"
        else:
            code, ct, body = 404, "text/html; charset=UTF-8", "<html><body>Not found</body></html>"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
