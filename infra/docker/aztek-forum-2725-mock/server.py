#!/usr/bin/env python3
"""Aztek Forum forum_2.php return XSS mock (CVE-2004-2725).

AZTEK_MODE: vuln (raw return in the page link) | patched (HTML-escaped) | echo (honeypot: every
path prints forum_2.php?page=<return> for any request).
AZTEK_BASE: install dir (default empty). Served under it: <base>/forum_2.php
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AZTEK_MODE", "patched")
BASE = os.environ.get("AZTEK_BASE", "")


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
        u = urlsplit(self.path)
        ret = parse_qs(u.query, keep_blank_values=True).get("return", [""])[0]
        if MODE != "vuln" and MODE != "echo":
            ret = html.escape(ret)
        if MODE == "echo" or u.path == BASE + "/forum_2.php":
            return self._send(200, "<html><body><a href=\"forum_2.php?page=%s\">Back</a></body></html>" % ret)
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
