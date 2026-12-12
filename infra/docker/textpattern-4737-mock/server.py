#!/usr/bin/env python3
"""Textpattern setup script path XSS mock (CVE-2014-4737).

TEXTPATTERN4737_MODE:
  vuln     /setup/index.php/<rest> echoes <rest> unencoded in the form action
  patched  the rest of the path is HTML-encoded
  echo     honeypot: every path is echoed unencoded (the witness must discard it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("TEXTPATTERN4737_MODE", "patched")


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
        if path.startswith("/setup/index.php"):
            rest = path[len("/setup/index.php"):]
            shown = rest if MODE in ("vuln", "echo") else html.escape(rest)
            self._send(200, '<html><body><h1>Textpattern</h1><form action="/setup/index.php%s" method="post">'
                            '<h2>Welcome to Textpattern</h2></form></body></html>' % shown)
        elif MODE == "echo":
            self._send(404, "<html><body>Not found %s <h2>Welcome to Textpattern</h2></body></html>" % path)
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
