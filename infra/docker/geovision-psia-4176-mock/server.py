#!/usr/bin/env python3
"""GeoVision IP camera PSIA resource index mock.

GEOVISION4176_MODE:
  vuln     /PSIA/indexr serves the ResourceList document without authentication
  patched  /PSIA/indexr asks for authentication (401)
  echo     honeypot: every path answers 200 with a ResourceList document lacking resource entries
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GEOVISION4176_MODE", "patched")

INDEX = ('<?xml version="1.0" encoding="UTF-8"?>\n'
         '<ResourceList version="1.0" xmlns="urn:psialliance-org">\n'
         '<Resource><name>System</name><type>resource</type><version>1.0</version></Resource>\n'
         '<Resource><name>Streaming</name><type>resource</type><version>1.0</version></Resource>\n'
         '</ResourceList>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/xml")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "echo":
            self._send(200, '<ResourceList version="1.0"></ResourceList>')
        elif path == "/PSIA/indexr":
            if MODE == "vuln":
                self._send(200, INDEX)
            else:
                self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="camera"')])
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
