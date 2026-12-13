#!/usr/bin/env python3
"""Tine 2.0 mock — bundled PHPExcel JAMA docs/download.php path info reflected XSS.

TINE_MODE:
  vuln     <dir>/library/.../JAMA/docs/download.php/<x> prints <x> unencoded; index.php is a Tine page
  patched  path info is HTML-encoded
  echo     honeypot: Tine page at index.php and every other path prints its path info unencoded
TINE_DIR: Tine folder, default "/tine"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("TINE_MODE", "patched")
DIR = os.environ.get("TINE_DIR", "/tine")
DOCS = DIR + "/library/PHPExcel/PHPExcel/Shared/JAMA/docs/"
HOME = "<html><head><title>Tine 2.0</title></head><body><!-- Tine 2.0 static files --><script src=\"Tinebase/js/x.js\"></script></body></html>"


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
        path = unquote(urlsplit(self.path).path)
        if path == DIR + "/index.php":
            return self._send(200, HOME)
        if MODE == "echo" and path.startswith(DOCS):
            return self._send(200, "<html><body>%s</body></html>" % path[len(DOCS):])
        if path.startswith(DOCS + "download.php/"):
            info = path[len(DOCS + "download.php/"):]
            if MODE != "vuln":
                info = html.escape(info, quote=True)
            return self._send(200, "<html><body>Download: <a href='%s'>file</a></body></html>" % info)
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
