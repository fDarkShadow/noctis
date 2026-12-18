#!/usr/bin/env python3
"""Express (Node.js) detection mock (no CVE).

EXPR_MODE
  vuln      GET / carries the X-Powered-By: Express header
  page      no header; the root page has the Express title and the "Welcome to Express" paragraph
  notfound  no header, root 404; the default 404 page shows NotFoundError and an express stack line
  patched   plain pages, no Express sign
  partial   only the Express title (1 point, below the threshold)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("EXPR_MODE", "patched")
PAGE = "<html><head><title>Express</title></head><body><h1>Express</h1><p>Welcome to Express</p></body></html>"
TITLE_ONLY = "<html><head><title>Express</title></head><body>hello</body></html>"
NOTFOUND = ("<html><body><pre>NotFoundError: Not Found<br> &nbsp; &nbsp;at /app/node_modules/express/lib/router/index.js:"
            "280:7<br></pre></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "vuln":
            if path == "/":
                return self._send(200, "<html><body>hello</body></html>", {"X-Powered-By": "Express"})
        elif MODE == "page" and path == "/":
            return self._send(200, PAGE)
        elif MODE == "notfound":
            return self._send(404, NOTFOUND)
        elif MODE == "partial" and path == "/":
            return self._send(200, TITLE_ONLY)
        elif MODE == "patched" and path == "/":
            return self._send(200, "<html><body>hello</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
