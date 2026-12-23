#!/usr/bin/env python3
"""Mock of the Presto Player readme for noctis."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PRESTO_MODE", "patched")  # vuln, patched, other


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
        if self.path == "/wp-content/plugins/presto-player/readme.txt":
            if MODE == "other":
                self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n")
                return
            version = "4.5.1" if MODE.startswith("vuln") else "4.5.2"
            self._send(200, "=== Presto Player ===\nContributors: 2winfactor, wpcrafter\nTags: video, audio\n"
                       "Stable tag: %s\n" % version)
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
