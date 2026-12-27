#!/usr/bin/env python3
"""Orthanc error reply mock (CVE-2024-22725), modelled on the 1.12.1 / 1.12.2 images.

ORTHANC_MODE: vuln = no Content-Type; patched = text/plain + nosniff; auth = 401; other = HTML 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ORTHANC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if MODE == "auth":
            self._send(401, "", [("WWW-Authenticate", 'Basic realm="Orthanc Secure Area"')])
        elif MODE == "other":
            self._send(404, f"<html><body>No such page: {path}</body></html>", [("Content-Type", "text/html")])
        else:
            body = ('{\n   "HttpError" : "Not Found",\n   "HttpStatus" : 404,\n   "Message" : "Unknown resource",\n'
                    '   "Method" : "GET",\n   "OrthancError" : "Unknown resource",\n   "OrthancStatus" : 17,\n'
                    f'   "Uri" : "{path}"\n}}\n')
            headers = [] if MODE == "vuln" else [("Content-Type", "text/plain"), ("X-Content-Type-Options", "nosniff")]
            self._send(404, body, headers)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
