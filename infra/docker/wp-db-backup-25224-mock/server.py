#!/usr/bin/env python3
"""WordPress with WP Database Backup. Modes: vuln (2.1.1), edge (5.1.2), patched (5.2), numeric (5.9), other (another plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DBBACKUP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/wp-database-backup/readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            # releases up to 5.3 declare "Stable tag: trunk"; old ones list the changelog oldest first
            tag, entries = {
                "vuln": ("trunk", ["1.0.0", "2.0", "2.1.1"]),
                "edge": ("trunk", ["5.1.2", "5.1.1", "5.0"]),
                "patched": ("trunk", ["5.2", "5.1.2", "5.1.1"]),
                "numeric": ("5.9", ["5.9", "5.8.2"]),
            }[MODE]
            changelog = "".join("= " + entry + " =\n* Release\n\n" for entry in entries)
            readme = "=== WP Database Backup ===\nStable tag: " + tag + "\n\n== Changelog ==\n\n" + changelog
            return self._send(200, readme, "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
