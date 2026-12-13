#!/usr/bin/env python3
"""ZENworks Mobile Management login XSS mock under /mobile. ZMM_MODE: vuln (username written raw into the value
attribute), patched (HTML-escaped), echo (every query value written raw -> witness suppresses)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl
from mocklib import serve

MODE = os.environ.get("ZMM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/mobile/index.php":
            return self._send(404, "Not found")
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        val = q.get("username", "")
        if MODE == "echo":
            val = "".join(q.values())
        elif MODE == "patched":
            val = escape(val)
        self._send(200, '<html><head><title>ZENworks Mobile Management</title></head><body><form>'
                        '<input type="text" name="username" value="%s"></form></body></html>' % val)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
