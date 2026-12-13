#!/usr/bin/env python3
"""Achievo login query-string XSS mock under /achievo. ACHIEVO_MODE: vuln (raw query string written into index.php),
patched (HTML-escaped), echo (the raw query of every path is written -> witness suppresses)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote
from mocklib import serve

MODE = os.environ.get("ACHIEVO_MODE", "patched")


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

    def _page(self, query):
        q = unquote(query)
        if MODE == "patched":
            q = escape(q)
        return ("<html><head><title>Achievo</title></head><body><form action=\"index.php?%s\">"
                "<label>Username</label><a>>Login</a></form></body></html>" % q)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo" and u.path.startswith("/achievo/"):
            return self._send(200, self._page(u.query))
        if u.path != "/achievo/index.php":
            return self._send(404, "Not found")
        self._send(200, self._page(u.query))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
