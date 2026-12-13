#!/usr/bin/env python3
"""WordPress ?author=<id> mock under /wordpress. WA_MODE: vuln (id 1 and 2 redirect to /author/<name>/, others 200),
patched (author archives are not redirected), echo (every id redirects -> unused-id control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("WA_MODE", "patched")
USERS = {"1": "admin", "2": "editor"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", loc=None):
        self.send_response(code)
        if loc:
            self.send_header("Location", loc)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/wordpress/":
            return self._send(404, b"Not found")
        aid = (parse_qs(u.query).get("author") or [""])[0]
        host = self.headers.get("Host", "localhost")
        if aid:
            name = USERS.get(aid)
            if MODE == "echo":
                name = name or "someone"
            if MODE != "patched" and name:
                return self._send(301, b"", "http://%s/wordpress/author/%s/" % (host, name))
            return self._send(404, b"<html>Not found</html>")
        self._send(200, b"<html><body>Blog home</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
