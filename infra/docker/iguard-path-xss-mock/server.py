#!/usr/bin/env python3
"""iGuard Security Access Control error page XSS mock. IGUARD_MODE: vuln (index.html identifies the device; any other
path is answered with an error page that writes the decoded path unescaped), patched (decoded path HTML-escaped), echo
(no iGuard branding, every path reflects the raw undecoded request path -> nothing decoded, no finding)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("IGUARD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, server=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if server:
            self.send_header("Server", server)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(404, "<html><body>Not found: %s</body></html>" % raw)
        if raw == "/index.html":
            return self._send(200, "<HTML><HEAD><TITLE>iGuard Security Access Control</TITLE></HEAD><BODY>Login</BODY></HTML>", "iGuard")
        p = unquote(raw)
        if MODE == "patched":
            p = escape(p, quote=True)
        self._send(404, "<HTML><BODY><font>Error 404: %s</font></BODY></HTML>" % p, "iGuard")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
