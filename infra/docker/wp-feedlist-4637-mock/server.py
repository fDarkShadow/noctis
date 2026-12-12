#!/usr/bin/env python3
"""WordPress FeedList plugin handler_image.php i parameter XSS mock (CVE-2010-4637).

WPFL_MODE:
  vuln     <dir>/wp-content/plugins/feedlist/handler_image.php prints i raw in the cached-file error
  patched  i is HTML-encoded
  echo     catch-all: every path prints the error message with i raw
WPFL_DIR: WordPress folder, default "/wordpress"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPFL_MODE", "patched")
DIR = os.environ.get("WPFL_DIR", "/wordpress")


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
        parts = urlsplit(self.path)
        i = parse_qs(parts.query).get("i", [""])[0]
        if MODE == "echo" or parts.path == DIR + "/wp-content/plugins/feedlist/handler_image.php":
            if MODE == "patched":
                i = html.escape(i)
            self._send(200, "Cached file for %s cannot be found" % i)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
