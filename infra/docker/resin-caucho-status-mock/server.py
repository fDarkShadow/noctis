#!/usr/bin/env python3
"""Caucho Resin /caucho-status mock.

RESINST_MODE: vuln (/caucho-status shows the status page) |
patched (/caucho-status answers 404) |
blanket (honeypot: every path returns the status page)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("RESINST_MODE", "patched")
PAGE = "<html><head><title>Status : Caucho Servlet Engine</title></head><body><h1>Status : Caucho Servlet Engine</h1><p>Resin-3.1.x</p><p>%cpu/thread 1.2</p></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Resin/3.1.8"
    sys_version = ""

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
        path = urlsplit(self.path).path.lower()
        if MODE == "blanket" or (MODE == "vuln" and path == "/caucho-status"):
            self._send(200, PAGE)
        else:
            self._send(404, "<html><body><h1>404 - File or directory not found.</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
