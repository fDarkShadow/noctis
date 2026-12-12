#!/usr/bin/env python3
"""WackoWiki footer mock (CVE-2004-2624).

WACKOWIKI2624_MODE:
  vuln     /WackoWiki footer says "WackoWiki R3.5"
  patched  footer says "WackoWiki R5.4"
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VERSION = "R3.5" if os.environ.get("WACKOWIKI2624_MODE", "patched") == "vuln" else "R5.4"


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
        if urlsplit(self.path).path == "/WackoWiki":
            self._send(200, '<html><body><h1>WackoWiki</h1><p>Powered by <a href="http://wackowiki.org/">'
                            'WackoWiki %s</a></p></body></html>' % VERSION)
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
