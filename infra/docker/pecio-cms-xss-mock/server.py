#!/usr/bin/env python3
"""Pecio CMS search XSS mock. PECIO_MODE: vuln (term printed raw, under /pecio), patched (term HTML-escaped),
echo (every query value printed raw -> witness suppresses)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl
from mocklib import serve

MODE = os.environ.get("PECIO_MODE", "patched")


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
        if u.path != "/pecio/index.php":
            return self._send(404, "Not found")
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        if q.get("target") != "search":
            return self._send(200, "<html><head><title>Pecio CMS</title></head><body>Pecio CMS home</body></html>")
        val = q.get("term", "")
        if MODE == "echo":
            val = "".join(q.values())
        elif MODE == "patched":
            val = escape(val)
        self._send(200, "<html><head><title>Pecio CMS</title></head><body><p>Search results for: %s</p></body></html>" % val)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
