#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# NES_MODE: vuln (guide served), patched (404), catchall (every path returns the guide title)
MODE = os.environ.get("NES_MODE", "patched")
PAGE = "<html><title>Netscape Enterprise Server Administrator's Guide</title></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, PAGE)
        if MODE == "vuln" and p in ("/help/contents.htm", "/manual/ag/contents.htm"):
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
