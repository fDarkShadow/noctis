#!/usr/bin/env python3
"""IIS global.asa retrieval mock.

GASA_MODE: vuln (/global.asa is served as text) |
patched (/global.asa is refused with 404) |
blanket (honeypot: every path returns the same ASP source)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GASA_MODE", "patched")
PAGE = "<SCRIPT LANGUAGE=VBScript RUNAT=Server>\nSub Application_OnStart\nEnd Sub\n</SCRIPT>\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/7.5"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path.lower()
        if MODE == "blanket" or (MODE == "vuln" and path == "/global.asa"):
            self._send(200, PAGE)
        else:
            self._send(404, "<html><body><h1>404 - File or directory not found.</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
