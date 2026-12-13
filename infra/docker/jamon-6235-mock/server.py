#!/usr/bin/env python3
"""JAMon mondetail.jsp ArraySQL XSS mock (CVE-2013-6235).

JAMON_MODE: vuln (ArraySQL printed unencoded inside an HTML comment) | patched (HTML-encoded) |
echo (honeypot: every path, GET or POST, prints every parameter unencoded)
JAMON_BASE: base path, default "" (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("JAMON_MODE", "patched")
BASE = os.environ.get("JAMON_BASE", "").rstrip("/")

MENU = "<html><head><title>JAMon</title></head><body><h1>>JAMon Admin</h1><h2>>Manage Monitor page <</h2></body></html>"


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

    def _params(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            params.update(parse_qsl(self.rfile.read(n).decode("latin-1"), keep_blank_values=True))
        return parts.path, params

    def _handle(self):
        path, params = self._params()
        if MODE == "echo":
            self._send(200, "<html><title>JAMon - Monitor Detail</title><body>>JAMon<br>>Manage Monitor page <br>%s</body></html>"
                       % " ".join(params.values()))
        elif path == BASE + "/menu.jsp":
            self._send(200, MENU)
        elif path == BASE + "/mondetail.jsp":
            val = params.get("ArraySQL", "")
            if MODE != "vuln":
                val = html.escape(val)
            self._send(200, "<html><head><title>JAMon - Monitor Detail</title></head><body><!-- ArraySQL: %s --></body></html>" % val)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    do_GET = _handle
    do_POST = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
