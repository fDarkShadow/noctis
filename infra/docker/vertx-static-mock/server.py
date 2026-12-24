#!/usr/bin/env python3
"""Vert.x-Web StaticHandler mock (CVE-2025-11965), responses copied from vertx-web 4.5.21 / 4.5.22.

vuln     includeHidden=false before the fix: /.git/config served, /.git refused
patched  includeHidden=false after the fix: both refused
default  includeHidden=true: both served, /.git redirects to /.git/
other    another server publishing the same repository (no Vert.x headers)
VERTX_PREFIX mounts the static root under a path such as /static."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VERTX_MODE", "patched")
PREFIX = os.environ.get("VERTX_PREFIX", "")
CONFIG = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
NOT_FOUND = "<html><body><h1>Resource not found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        cache = () if MODE == "other" else (("cache-control", "public, immutable, max-age=86400"),)
        if path == PREFIX + "/.git/config" and MODE != "patched":
            self._send(200, CONFIG, cache)
        elif path == PREFIX + "/.git" and MODE in ("default", "other"):
            self._send(301, "", (("location", path + "/"),))
        else:
            self._send(404, NOT_FOUND, (("content-type", "text/html; charset=utf-8"),))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
