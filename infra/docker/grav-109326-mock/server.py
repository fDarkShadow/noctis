#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("GRAV_GIT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        config = "[core]\n\trepositoryformatversion = 0\n"
        if self.path == "/":
            return self._send(200, '<html><head><meta name="generator" content="GravCMS" /></head></html>')
        if MODE == "catchall" and self.path.endswith("/.git/config"):
            return self._send(200, config, "text/plain")
        if self.path == "/user/.git/config":
            if MODE == "vuln":
                return self._send(200, config, "text/plain")
            return self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
