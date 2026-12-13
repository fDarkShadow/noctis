#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# SCM_MODE: vuln (.git/HEAD and .hg/requires served), patched (403), catchall (every path returns git HEAD content)
MODE = os.environ.get("SCM_MODE", "patched")
FILES = {"/.git/HEAD": "ref: refs/heads/main\n", "/.hg/requires": "revlogv1\nstore\nfncache\n"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, "ref: refs/heads/main\n")
        if p in FILES:
            return self._send(200, FILES[p]) if MODE == "vuln" else self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
