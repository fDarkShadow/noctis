#!/usr/bin/env python3
"""TinyWebGallery gallery page under /twg. Modes: vuln (2.5), patched (2.8), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
VERSION = "2.5" if MODE == "vuln" else "2.8"
PAGE = ('<html><body><a href="http://www.tinywebgallery.com"><img height="15" width="55" '
        'alt="powered&nbsp;by&nbsp;TinyWebGallery ' + VERSION + '" src="buttons/twg.gif"></a></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><body>A photo gallery, not this one 2.5</body></html>")
        if self.path == "/twg/":
            return self._send(200, PAGE)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
