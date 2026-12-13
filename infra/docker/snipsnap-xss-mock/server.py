#!/usr/bin/env python3
"""SnipSnap search XSS mock. SNIPSNAP_MODE: vuln (query printed raw, under /space), patched (query HTML-escaped),
echo (every query value printed raw -> witness suppresses)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl
from mocklib import serve

MODE = os.environ.get("SNIPSNAP_MODE", "patched")

HEAD = '<html><head><meta name="generator" content="SnipSnap 1.0b3" /><title>SnipSnap</title></head><body><a href="/space/start">>SnipSnap</a>'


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
        if u.path == "/space/start":
            return self._send(200, HEAD + "</body></html>")
        if u.path != "/space/snipsnap-search":
            return self._send(404, "Not found")
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        val = q.get("query", "")
        if MODE == "echo":
            val = "".join(q.values())
        elif MODE == "patched":
            val = escape(val)
        self._send(200, HEAD + "<p>Search results for: %s</p></body></html>" % val)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
