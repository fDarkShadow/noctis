#!/usr/bin/env python3
"""Ampache login.php username-parameter XSS mock (no CVE).

ALX_MODE
  vuln      login.php?username=... reflects the value unescaped in an Ampache login page
  patched   the value is HTML-escaped
  catchall  every path reflects the value unescaped in a page that is not Ampache (the title check must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ALX_MODE", "patched")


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
        u = urlsplit(self.path)
        v = parse_qs(u.query).get("username", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html><body>echo: " + v + "</body></html>")
        if u.path == "/login.php":
            shown = v if MODE == "vuln" else html.escape(v)
            return self._send(200, '<html><head><title> Ampache -- Pull Your Music Out of Your Pocket</title></head><form><input name="username" value="' + shown + '"></form></html>')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
