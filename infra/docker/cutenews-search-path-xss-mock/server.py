#!/usr/bin/env python3
"""CuteNews search.php path XSS mock.

CUTENEWS_MODE:
  vuln     /search.php/<path info> echoes the decoded path info unencoded in the form action
  patched  the path info is HTML-encoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("CUTENEWS_MODE", "patched")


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
        path = unquote(self.path)
        if path.startswith("/search.php"):
            if MODE != "vuln":
                path = html.escape(path)
            return self._send(200, "<html><form action=\"%s?subaction=search\" method=\"post\"></form></html>" % path)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
