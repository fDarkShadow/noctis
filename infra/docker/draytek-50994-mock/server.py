#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("DRAYTEK_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            series = "V300B" if VARIANT == "other" else "V2960"
            return self._send(200, f'<html><head><title>Vigor Login Page</title></head><script>var isomorphicDir="{series}/sc/";</script></html>')
        if self.path == "/mobile/login.html":
            built = "Tue, 09 Mar 2021 07:36:35 GMT" if VULN else "Wed, 13 Apr 2022 13:15:50 GMT"
            return self._send(200, "<html></html>", headers=(("Last-Modified", built),))
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
