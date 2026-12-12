#!/usr/bin/env python3
"""Pro Chat Rooms 3.0.2 mock — index.php landing page and profiles/index.php.

CVE-2008-6501: profiles/index.php prints the gud parameter without encoding.
PROCHAT_MODE: vuln (raw echo) | patched (htmlspecialchars) | catchall (every page echoes
the decoded query raw, product title included: must give no finding).
PROCHAT_DIR: install directory prefix (default "/prochatrooms"; "" = web root).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PROCHAT_MODE", "patched")
DIR = os.environ.get("PROCHAT_DIR", "/prochatrooms")

INDEX = "<html><head><title>Pro Chat Rooms</title></head><body><h1>Pro Chat Rooms</h1><form action=\"login.php\" method=\"post\"></form></body></html>"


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
        u = urlsplit(self.path)
        gud = parse_qs(u.query).get("gud", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html><head><title>Pro Chat Rooms</title></head><body>%s</body></html>" % unquote(u.query))
        if u.path == DIR + "/index.php":
            return self._send(200, INDEX)
        if u.path == DIR + "/profiles/index.php":
            val = gud if MODE == "vuln" else html.escape(gud)
            return self._send(200, "<html><body><h2>Profile of %s</h2></body></html>" % val)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
