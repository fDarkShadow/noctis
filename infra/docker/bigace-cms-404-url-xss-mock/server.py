#!/usr/bin/env python3
"""BigACE requested-URL XSS mock.

BIGACE_MODE:
  vuln     any unknown path is answered with a 404 page that reflects the decoded path in the shape
           the check's pattern expects: `` &lt;img src=d onclick=confirm(TOKEN) ``
  patched  the path is fully HTML-encoded
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("BIGACE_MODE", "patched")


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
        if self.path == "/":
            return self._send(200, '<html><head><meta name="generator" content="BIGACE 2.7"></head></html>')
        path = unquote(self.path)
        if MODE == "vuln":
            m = re.search(r"<img src=d onclick=confirm\(([^)]*)\)", path)
            if m:
                return self._send(404, "<p>Not found: `` &lt;img src=d onclick=confirm(%s) ``</p>" % m.group(1))
        self._send(404, "<p>Not found: %s</p>" % html.escape(path))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
