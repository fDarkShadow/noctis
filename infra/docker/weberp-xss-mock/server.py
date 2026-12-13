#!/usr/bin/env python3
"""webERP AccountSections.php path-info reflected XSS mock (no CVE).

WE_MODE
  vuln      /webERP/AccountSections.php/<x> prints the decoded <x> (the request path info) into the page unescaped
  patched   the path info is HTML-escaped
  catchall  every path echoes the whole request path unescaped (the other-script control must keep it clean)
"""
import html
import os
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WE_MODE", "patched")
PAGE = "/webERP/AccountSections.php/"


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
            self._send(200, "<html><title>webERP</title><form action=\"%s\"></form></html>" % path)
        elif path == "/webERP/index.php":
            self._send(200, "<html><title>webERP Login screen</title></html>")
        elif path.startswith(PAGE):
            rest = path[len(PAGE):]
            rest = rest if MODE == "vuln" else html.escape(rest)
            self._send(200, "<html><form action=\"AccountSections.php/%s\"></form></html>" % rest)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
