#!/usr/bin/env python3
"""WordPress with Child Themes (CVE-2025-52755). CT_MODE: vuln (1.0.1), patched (a later 1.1), other (another child theme plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CT_MODE", "patched")
README = "/wp-content/plugins/child-themes/readme.txt"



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
            owner = "someone" if MODE == "other" else "MrWiblog"
            newer = "Version 1.1: Escaping\n" if MODE == "patched" else ""
            return self._send(200, f"=== Child Themes ===\nContributors: {owner}\nStable tag: trunk\n\n== Changelog ==\n{newer}Version 1.0.1: Tested with 4.8.3\nVersion 1.0: Initial commit\n\n== Upgrade Notice ==\n", "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
