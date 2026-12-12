#!/usr/bin/env python3
"""WordPress Platinum SEO Pack search title XSS mock (CVE-2013-5918).

WPSEO5918_MODE:
  vuln     /?s= is decoded (C-style hex escapes) and printed unencoded in the page title
  patched  the decoded term is HTML-encoded
  echo     honeypot: every path prints every decoded query value unencoded (the witness must suppress it)
WPSEO5918_DIR: install path, default ""; other paths answer 404.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WPSEO5918_MODE", "patched")
DIR = os.environ.get("WPSEO5918_DIR", "")


def stripcslashes(v):
    return re.sub(r"\\x([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), v)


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
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path not in (DIR + "/", DIR):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(stripcslashes(v) for v in params.values()))
            return
        term = stripcslashes(params.get("s", ""))
        if MODE != "vuln":
            term = html.escape(term)
        self._send(200, "<html><head><title>Search Results for %s | My Blog</title></head><body>Blog</body></html>" % term)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
