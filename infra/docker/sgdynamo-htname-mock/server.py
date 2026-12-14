#!/usr/bin/env python3
"""Sgdynamo sgdynamo.exe HTNAME path disclosure mock (no CVE).

GET <dir>/sgdynamo.exe?HTNAME=sgdynamo.exe   answers a page naming the physical path of the executable

SGD_MODE:
  vuln     the page carries "C:\\Inetpub\\scripts\\sgdynamo.exe"
  patched  the page carries no path
  echo     honeypot: every path prints the same page with the path
SGD_DIR: application folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SGD_MODE", "patched")
DIR = os.environ.get("SGD_DIR", "")
LEAK = "<html><body>Error: cannot open C:\\Inetpub\\scripts\\sgdynamo.exe</body></html>"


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
            return self._send(200, LEAK)
        if path == DIR + "/sgdynamo.exe":
            return self._send(200, LEAK if MODE == "vuln" else "<html><body>Service</body></html>")
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
