#!/usr/bin/env python3
"""Xerver chooseDirectory currentPath XSS mock (CVE-2009-3562).

XERVER3562_MODE:
  vuln     /action=chooseDirectory&currentPath=<v> writes <v> unencoded into the page
  patched  the value is HTML-encoded
  echo     honeypot: every request path is echoed unencoded (the witness must discard it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote

from mocklib import serve

MODE = os.environ.get("XERVER3562_MODE", "patched")
ACTION = "/action=chooseDirectory"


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
        raw = unquote(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % raw)
        elif raw.startswith(ACTION):
            # Xerver puts the parameters in the path, with no "?"
            params = dict(parse_qsl(raw[len(ACTION):].lstrip("&"), keep_blank_values=True))
            value = params.get("currentPath", "")
            shown = value if MODE == "vuln" else html.escape(value)
            self._send(200, "<html><body><p>Directory: %s</p></body></html>" % shown)
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
