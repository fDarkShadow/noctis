#!/usr/bin/env python3
"""Discourse detection mock.

DSC_MODE:
  vuln     /forum/ and /forum/login: Discourse pages with the generator meta tag
  patched  same paths: generic page
  echo     every path answers 200 and reflects the path (no Discourse meta tag: must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("DSC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, "<html><body>Discourse %s</body></html>" % path
        elif path in ("/forum/", "/forum/login") and MODE == "vuln":
            code, body = 200, '<html><head><meta name="generator" content="Discourse 3.2.1 - https://github.com/discourse/discourse"></head><body>forum</body></html>'
        elif path in ("/forum/", "/forum/login"):
            code, body = 200, "<html><head><title>Welcome</title></head><body>It works</body></html>"
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
