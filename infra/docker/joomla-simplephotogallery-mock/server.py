#!/usr/bin/env python3
"""Joomla Simple Photo Gallery upload handler mock. JSP_MODE: vuln (uploadFile.php answers 200) | patched (403) |
echo (every path answers 200 -> the absent-script control suppresses it). JSP_DIR: install folder, default /joomla."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("JSP_MODE", "patched")
DIR = os.environ.get("JSP_DIR", "/joomla")
PATH = DIR + "/administrator/components/com_simplephotogallery/lib/uploadFile.php"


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
        p = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, "ok")
        if p == PATH:
            return self._send(200, "") if MODE == "vuln" else self._send(403, "Forbidden")
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
