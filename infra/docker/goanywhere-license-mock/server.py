#!/usr/bin/env python3
"""GoAnywhere MFT license activation redirect, before and after 7.8.4."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

# vuln | patched | other (a site that redirects everything to its login page)
MODE = os.environ.get("GOANYWHERE_MODE", "patched")
PREFIX = os.environ.get("GOANYWHERE_PREFIX", "/goanywhere")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, location=None):
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "other":
            return self._send(302, "/login?next=" + path)
        if not path.startswith(PREFIX + "/license/Unlicensed.xhtml/"):
            return self._send(404)
        if MODE == "vuln" and "GARequestAction=activate" in query:
            return self._send(302, "https://my.goanywhere.com/lic/request?bundle=bm9jdGlzLW1vY2stbGljZW5zZS1yZXF1ZXN0")
        return self._send(302, PREFIX + "/license/Unlicensed.xhtml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
