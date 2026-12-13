#!/usr/bin/env python3
"""phpBB Fetch All mod mock — index.php footer shows the mod version.

FETCHALL_MODE: vuln (Fetch All 2.0.11), patched (Fetch All 2.0.12), none (plain phpBB, no mod)
FETCHALL_DIR (default "") is the directory the board is served under.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("FETCHALL_MODE", "patched")
DIR = os.environ.get("FETCHALL_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path not in (DIR + "/index.php", DIR + "/"):
            return self._send(404, "Not found")
        foot = {"vuln": "Fetch by phpBB Fetch All 2.0.11", "patched": "Fetch by phpBB Fetch All 2.0.12", "none": ""}[MODE]
        self._send(200, "<html><body>Powered by phpBB<br>%s</body></html>" % foot)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
