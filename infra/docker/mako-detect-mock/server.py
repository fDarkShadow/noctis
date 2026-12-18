#!/usr/bin/env python3
"""Mako Web Server mock (no CVE).

MAKODET_MODE
  vuln       Server: MakoServer.net/2.5 on every reply (404 for unknown paths)
  lookalike  Server: Mako-Proxy/1.0 (must not match)
  patched    Server: nginx
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MAKODET_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        if MODE == "vuln":
            return "MakoServer.net/2.5"
        if MODE == "lookalike":
            return "Mako-Proxy/1.0"
        return "nginx"

    def do_GET(self):
        body = b"Not found"
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
