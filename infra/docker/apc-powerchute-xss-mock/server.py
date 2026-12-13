#!/usr/bin/env python3
"""PowerChute Business Edition referrer XSS mock. PCBE_MODE: vuln (raw "referrer" written into /security/applet),
patched (HTML-escaped), echo (the raw "referrer" of every /security/ path is written -> witness suppresses)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("PCBE_MODE", "patched")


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
        v = (parse_qs(query).get("referrer") or [""])[0]
        if MODE == "patched":
            v = escape(v)
        return "<html><body><h1>PowerChute Business Edition</h1><form action=\"%s\"></form></body></html>" % v

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/security/loginform":
            return self._send(200, "<html><body><h1>PowerChute Business Edition</h1>Login</body></html>")
        if MODE == "echo" and u.path.startswith("/security/"):
            return self._send(200, self._page(u.query))
        if u.path == "/security/applet":
            return self._send(200, self._page(u.query))
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
