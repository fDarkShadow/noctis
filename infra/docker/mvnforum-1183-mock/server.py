#!/usr/bin/env python3
"""mvnForum search request XSS mock (CVE-2005-1183).

MVN_MODE: vuln (request name printed unencoded in the OnlineMember error) | patched (encoded) |
echo (honeypot: every path echoes the raw request path, without the product sentence)
MVN_BASE: install folder, default empty (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("MVN_MODE", "patched")
BASE = os.environ.get("MVN_BASE", "").rstrip("/")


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
        if MODE == "echo":
            self._send(200, "<html><body><p>%s</p></body></html>" % self.path)
            return
        if not self.path.startswith(BASE + "/search="):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        name = unquote(self.path[len(BASE):])
        val = name if MODE == "vuln" else html.escape(name)
        self._send(200, "<html><body><h3>Error</h3><p>There is no matching entry in OnlineMember for '%s'</p></body></html>" % val)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
