#!/usr/bin/env python3
"""Subrion CMS search path XSS mock (CVE-2014-9120).

SUBRION9120_MODE:
  vuln     /search/<rest> echoes <rest> unencoded
  patched  the rest of the path is HTML-encoded
  echo     honeypot: every path is echoed unencoded (the witness must discard it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("SUBRION9120_MODE", "patched")
FOOT = '<div id="footer">Powered by Subrion CMS</div>'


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
        if path == "/index.php":
            self._send(200, '<html><head><meta name="generator" content="Subrion CMS"></head><body>Home' + FOOT + '</body></html>')
        elif path.startswith("/search/"):
            rest = path[len("/search/"):]
            shown = rest if MODE in ("vuln", "echo") else html.escape(rest)
            self._send(200, '<html><head><style>.q{content:"%s"}</style></head><body>Search%s</body></html>' % (shown, FOOT))
        elif MODE == "echo":
            self._send(404, "<html><body>Not found %s%s</body></html>" % (path, FOOT))
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
