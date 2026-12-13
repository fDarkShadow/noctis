#!/usr/bin/env python3
"""Hero Framework login username XSS mock (no CVE).

HFW_MODE
  vuln      /users/login (also under /hero_os, /framework and /hero) reflects username unescaped; other pages do not reflect it
  patched   username is HTML-escaped
  catchall  every request reflects username unescaped (the absent-page control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("HFW_MODE", "patched")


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
        name = parse_qs(u.query).get("username", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html>>Password< " + name + "</html>")
        if u.path in ("/users/login", "/hero_os/users/login", "/framework/users/login", "/hero/users/login"):
            shown = name if MODE == "vuln" else html.escape(name)
            return self._send(200, "<html>>Password< " + shown + "</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
