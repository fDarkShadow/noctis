#!/usr/bin/env python3
"""WordPress with Slide Puzzle (CVE-2025-52751). SP_MODE: vuln (1.1.0), old (1.0.0), patched (a later 1.2.0), other (another puzzle plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SP_MODE", "patched")
README = "/wp-content/plugins/slide-puzzle/readme.txt"



class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == README:
            name, owner = ("Sliding Puzzle Game", "someone") if MODE == "other" else ("Slide Puzzle", "Jordi Colome")
            version = {"old": "1.0.0", "patched": "1.2.0"}.get(MODE, "1.1.0")
            return self._send(200, f"=== {name} ===\nContributors: {owner}\nStable tag: {version}\n", "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
