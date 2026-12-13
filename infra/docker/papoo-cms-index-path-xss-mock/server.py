#!/usr/bin/env python3
"""Papoo CMS index.php path XSS mock.

PAPOO_MODE:
  vuln     /index.php/<path info> echoes the value unencoded
  patched  the value is HTML-encoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("PAPOO_MODE", "patched")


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
        pre = "/index.php"
        if path.startswith(pre):
            val = path[len(pre):]
            if MODE != "vuln":
                val = html.escape(val)
            return self._send(200, "<html><head><title>Papoo CMS</title></head><body><a href=\"%s\">link</a></body></html>" % val)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
