#!/usr/bin/env python3
"""CubeCart index.php searchStr XSS mock (CVE-2005-3152).

CUBE_MODE: vuln (searchStr printed unencoded) | patched (encoded) |
echo (honeypot: every path echoes the raw query string)
CUBE_BASE: script folder, default /upload
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("CUBE_MODE", "patched")
BASE = os.environ.get("CUBE_BASE", "/upload").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body><p>%s</p></body></html>" % parts.query)
            return
        if parts.path != BASE + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        t = ""
        for kv in parts.query.split("&"):
            if kv.startswith("searchStr="):
                t = unquote(kv[10:])
        if MODE == "vuln":
            val = t
        else:
            val = html.escape(t)
        self._send(200, "<html><body><form><input name=\"searchStr\" value=\"%s\"></form></body></html>" % val)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
