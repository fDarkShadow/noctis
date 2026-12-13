#!/usr/bin/env python3
"""PsychoStats login.php login XSS mock (CVE-2004-1417).

PS_MODE: vuln (login printed unencoded) | patched (encoded) |
echo (honeypot: every path echoes the raw query string)
PS_BASE: script folder, default empty (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("PS_MODE", "patched")
BASE = os.environ.get("PS_BASE", "").rstrip("/")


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
            self._send(200, "<html><body><p>%s</p></body></html>" % unquote(parts.query))
            return
        if parts.path != BASE + "/login.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        t = ""
        for kv in parts.query.split("&"):
            if kv.startswith("login="):
                t = unquote(kv[6:])
        val = t if MODE == "vuln" else html.escape(t)
        self._send(200, "<html><body><form><input type=\"text\" name=\"login\" value=\"%s\"></form></body></html>" % val)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
