#!/usr/bin/env python3
"""WordPress Avada fusion-forms directory listing — target for wordpress/CVE-2024-2340.

AVADA_MODE:
  vuln      /wp-content/uploads/fusion-forms/ answers 200 with an Apache "Index of" page;
            other upload directories 404.
  patched   indexing off: 403 for the directory, 404 elsewhere.
  catchall  every path answers 200 with an "Index of" page (control must suppress it).
  echo      every path answers 200 and echoes the request path in a heading.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AVADA_MODE", "patched")
TARGET = "/wp-content/uploads/fusion-forms/"


def index(path):
    p = path.rstrip("/") or "/"
    return (
        "<html><head><title>Index of " + p + "</title></head><body><h1>Index of " + p + "</h1>"
        '<ul><li><a href="/">Parent Directory</a></li><li><a href="cv.pdf">cv.pdf</a></li></ul>'
        "<address>Apache/2.4.57 (Debian) Server at localhost Port 80</address></body></html>"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _any(self):
        path = self.path.split("?", 1)[0]
        if MODE == "echo":
            self._send(200, "<html><body><h1>Directory listing for " + path + "</h1></body></html>")
        elif MODE == "catchall":
            self._send(200, index(path))
        elif MODE == "vuln" and path == TARGET:
            self._send(200, index(path))
        elif MODE == "patched" and path == TARGET:
            self._send(403, "<html><body><h1>Forbidden</h1></body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    do_GET = _any
    do_POST = _any
    do_HEAD = _any


if __name__ == "__main__":
    serve(Handler, HTTPServer)
