#!/usr/bin/env python3
"""Xedus sample pages XSS mock (CVE-2004-1645).

XEDUS1645_MODE: vuln (parameter printed raw) | patched (escaped) | echo (honeypot: every path
prints the raw query value). Pages: /test.x?username=, /TestServer.x?username=,
/testgetrequest.x?param=
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XEDUS1645_MODE", "patched")
PAGES = {"/test.x": "username", "/TestServer.x": "username", "/testgetrequest.x": "param"}


class Handler(BaseHTTPRequestHandler):
    server_version = "Xedus/1.0"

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
        q = parse_qs(u.query, keep_blank_values=True)
        val = (q.get("username") or q.get("param") or [""])[0]
        if MODE == "echo" or u.path in PAGES:
            if MODE == "patched":
                val = html.escape(val)
            return self._send(200, "<html><body>Hello %s</body></html>" % val)
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
