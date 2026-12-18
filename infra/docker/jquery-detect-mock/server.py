#!/usr/bin/env python3
"""jQuery detection mock (no CVE).

JQUERY_MODE:
  vuln      GET / references /js/jquery-3.6.0.min.js and that file carries the jQuery header
  vuln_rel  GET / references a relative "assets/jquery.js" (JavaScript Library header, version 1.12.4)
  patched   GET / has no jQuery script tag
  partial   the page references jquery but the file is 404
  echo      every path returns the HTML page (the "script" is HTML without a jQuery header)
  external  the script tag points to a CDN host (not fetched, no finding)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("JQUERY_MODE", "patched")
INDEX = {
    "vuln": '<html><head><script src="/js/jquery-3.6.0.min.js"></script></head><body>Hi</body></html>',
    "vuln_rel": '<html><head><script src="assets/jquery.js"></script></head><body>Hi</body></html>',
    "partial": '<html><head><script src="/js/jquery-3.6.0.min.js"></script></head><body>Hi</body></html>',
    "echo": '<html><head><script src="/js/jquery-3.6.0.min.js"></script></head><body>Hi</body></html>',
    "external": '<html><head><script src="https://cdn.example.com/jquery-3.6.0.min.js"></script></head></html>',
}.get(MODE, "<html><body>Hello</body></html>")
FILES = {
    "vuln": ("/js/jquery-3.6.0.min.js", "/*! jQuery v3.6.0 | (c) OpenJS Foundation and other contributors | jquery.org/license */\n!function(e,t){}"),
    "vuln_rel": ("/assets/jquery.js", "/*!\n * jQuery JavaScript Library v1.12.4\n * http://jquery.com/\n */\n(function(){})"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, INDEX)
        if path == "/":
            return self._send(200, INDEX)
        f = FILES.get(MODE)
        if f and path == f[0]:
            return self._send(200, f[1], "application/javascript")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
