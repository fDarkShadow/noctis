#!/usr/bin/env python3
"""Zope error page path disclosure mock.

ZOPE_MODE:
  vuln     a POST to an unknown path answers 404 with a Bobo-Exception-File header and a File line
  patched  a POST to an unknown path answers a plain 404 page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ZOPE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = b"<html>Not found</html>"
        self.send_response(404)
        if MODE == "vuln":
            self.send_header("Bobo-Exception-File", "/usr/lib/zope/lib/python/ZPublisher/Publish.py")
            body = b"<html>Error Value: Not found\nFile /usr/lib/zope/lib/python/ZPublisher/Publish.py, line 1</html>"
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST


if __name__ == "__main__":
    serve(Handler, HTTPServer)
