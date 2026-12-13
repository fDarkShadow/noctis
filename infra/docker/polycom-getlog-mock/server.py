#!/usr/bin/env python3
"""Polycom mock — /a_getlog.cgi?name=../../../<file> directory traversal.

POLYCOM_MODE:
  vuln     a_getlog.cgi serves /etc/passwd for name=../../../etc/passwd, other files 404
  patched  a_getlog.cgi answers 404 to any name containing ../
  always   a_getlog.cgi returns the passwd content for any request (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("POLYCOM_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"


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
        u = urlsplit(self.path)
        if u.path == "/":
            return self._send(200, "<html><title>Polycom Web Interface</title></html>")
        if u.path == "/a_getlog.cgi":
            name = parse_qs(u.query).get("name", [""])[0]
            if MODE == "always":
                return self._send(200, PASSWD)
            if MODE == "vuln" and name == "../../../etc/passwd":
                return self._send(200, PASSWD)
            return self._send(404, "No such log")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
