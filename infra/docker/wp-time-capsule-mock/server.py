#!/usr/bin/env python3
"""WP Time Capsule mock: vuln (1.22.29), patched (1.22.30) or other (no plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPTC_MODE", "patched")
DIR = os.environ.get("WPTC_DIR", "")
FILE = "/wp-content/plugins/wp-time-capsule/readme.txt"
VERSION = "1.22.30" if MODE == "patched" else "1.22.29"
README = ("=== Backup and Staging by WP Time Capsule ===\n\nContributors: WPTimeCapsule\nStable tag: "
          + VERSION + "\n")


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
        if MODE != "other" and self.path.split("?")[0] == DIR + FILE:
            self._send(200, README)
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
