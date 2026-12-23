#!/usr/bin/env python3
"""EverSync web root.

EVERSYNC_MODE is vuln / patched (files/ denied) / blanket (the database for every path under files/) /
other (a site answering every path with the same page).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("EVERSYNC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        login = "<html><head><title>EverSync - Login</title></head><body>EverSync</body></html>"
        database = b"SQLite format 3\x00" + b"\x00" * 32 + b"CREATE TABLE config users filesystem files history"
        if MODE == "other":
            return self._send(200, login)
        if path == "/index.php":
            return self._send(200, login)
        if MODE == "blanket" and path.startswith("/files/"):
            return self._send(200, database, "application/octet-stream")
        if MODE == "vuln" and path == "/files/db.sq3":
            return self._send(200, database, "application/octet-stream")
        return self._send(403 if path.startswith("/files/") else 404, "denied")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
