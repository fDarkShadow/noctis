#!/usr/bin/env python3
"""WordPress site with (vuln) or without (patched) the mar.php web shell."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SEOTHEME_MODE", "patched")  # vuln | patched | echo
SHELL_PATH = os.environ.get("SEOTHEME_PATH", "/wp-content/themes/seotheme/mar.php")
SHELL = ('<html><head><link rel="icon" href="//0x5a455553.github.io/MARIJUANA/icon.png"></head>'
         '<body><form enctype="multipart/form-data" method="post"><input type="file" name="zb"></form></body></html>')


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
        if MODE == "echo" or (MODE == "vuln" and self.path == SHELL_PATH):
            self._send(200, SHELL)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
