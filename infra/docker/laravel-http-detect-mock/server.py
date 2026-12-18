#!/usr/bin/env python3
"""Laravel / Telescope detection mock (no CVE).

LARAVEL_MODE
  vuln     / serves the Laravel welcome page (title, m-b-md block, laravelVersion)
  ctx      /laravel/telescope serves the Telescope dashboard (second dir + Telescope markers)
  patched  not served (404)
  echo     every path returns the welcome page (control must suppress it)
  partial  200 page with only the title (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LARAVEL_MODE", "patched")
WELCOME = ('<html><head><title>Laravel</title></head><body><div class="title m-b-md">Laravel</div>'
           '<script>var laravelVersion = "10.48.4";</script></body></html>')
TELESCOPE = '<html><body><strong>Laravel</strong> Telescope<div id="telescope" v-cloak></div></body></html>'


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, WELCOME)
        if MODE == "vuln" and path == "/":
            return self._send(200, WELCOME)
        if MODE == "ctx" and path == "/laravel/telescope":
            return self._send(200, TELESCOPE)
        if MODE == "partial" and path == "/":
            return self._send(200, "<html><head><title>Laravel</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
