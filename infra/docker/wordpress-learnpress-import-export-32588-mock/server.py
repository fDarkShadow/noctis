#!/usr/bin/env python3
"""Mock of a WordPress site with LearnPress Export Import. MOCK_MODE: vuln, patched, other (another product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
VERSION = "4.0.4" if MODE == "patched" else "4.0.3"
README = "===  LearnPress Export Import - WordPress extension for LearnPress  ===\nContributors: x\nStable tag: " + VERSION + "\n\n== Changelog ==\n\n= " + VERSION + " =\n* Changes\n"
if MODE == "other":
    README = "=== Another Plugin ===\nStable tag: 1.0.0\n"
READMES = {'/wp-content/plugins/learnpress-import-export/readme.txt'}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in READMES:
            self._send(200, README)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
