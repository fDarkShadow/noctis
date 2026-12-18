#!/usr/bin/env python3
"""Snom phone web interface detection mock (no CVE).

GET /

SNOM_MODE
  vuln     200 page whose title names a Snom model
  realm    401 with Server: snom embedded and Basic realm="snom"
  patched  plain 404 page
  generic  401 with an unrelated Basic realm (must not be reported)
  lookalike 200 page titled "snomed terminology" (must not be reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SNOM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/":
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, "<HTML><HEAD><TITLE>snom 370</TITLE></HEAD><BODY>Phone web interface</BODY></HTML>")
        if MODE == "realm":
            return self._send(401, "Unauthorized", [("Server", "snom embedded"), ("WWW-Authenticate", 'Basic realm="snom 821"')])
        if MODE == "generic":
            return self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="Restricted"')])
        if MODE == "lookalike":
            return self._send(200, "<html><head><title>snomed terminology</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
