#!/usr/bin/env python3
"""MercuryBoard index.php path-info XSS mock (no CVE).

MPX_MODE
  vuln      /index.php/<path> reflects the path unescaped in a MercuryBoard page
  patched   the path is HTML-escaped
  catchall  every path reflects itself unescaped in a page that does not name MercuryBoard (the product check must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("MPX_MODE", "patched")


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
        if MODE == "catchall":
            return self._send(200, "<html><body>echo: " + path + "</body></html>")
        if path.startswith("/index.php/"):
            shown = path if MODE == "vuln" else html.escape(path)
            return self._send(200, '<html><title>MercuryBoard</title><form action="' + shown + '"></form></html>')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
