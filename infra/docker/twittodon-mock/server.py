#!/usr/bin/env python3
"""Twittodon download.php mock (CVE-2025-63950). Modes: vuln, patched (json_decode), quiet (errors hidden), other."""
import os, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TWITTODON_MODE", "patched")
TITLE = "Some other site" if MODE == "other" else "Twittodon.com - Connect your Twitter and Mastodon accounts and verify it!"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, "<html><head><title>%s</title></head><body></body></html>" % TITLE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        value = urllib.parse.parse_qs(data).get("export_data", [""])[0]
        if self.path != "/download.php":
            return self._send(404, "Not found")
        if value.startswith('C:7:"Closure"') and MODE in ("vuln", "other"):
            return self._send(200, "<br />\n<b>Fatal error</b>:  Uncaught Exception: Unserialization of 'Closure' is "
                                   "not allowed in /var/www/html/download.php:3\nStack trace:\n#0 {main}\n")
        if value.startswith('C:7:"Closure"') and MODE == "quiet":
            return self._send(500, "")
        self._send(200, "", "application/csv")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
