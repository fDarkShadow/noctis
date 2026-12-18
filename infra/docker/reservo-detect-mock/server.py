#!/usr/bin/env python3
"""Reservo Image Hosting detected mock.

RESERVO_MODE:
  vuln     /: Reservo Image Hosting home page
  patched  /: generic page
  echo     every path answers 200 and reflects the path (no markers: must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("RESERVO_MODE", "patched")
PAGE = "<html><head><link rel=\"stylesheet\" href=\"/themes/reservo/frontend/style.css\"></head><body>Reservo</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, "Reservo %s" % path
        elif path == "/" and MODE == "vuln":
            code, body = 200, PAGE
        elif path == "/":
            code, body = 200, "<html><head><title>Welcome</title></head><body>It works</body></html>"
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
