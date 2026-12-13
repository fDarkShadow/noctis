#!/usr/bin/env python3
"""GetSimple CMS data/other/user.xml credentials disclosure mock.

GSXML_MODE:
  vuln     <dir>/data/other/user.xml serves the account file
  patched  data/ is denied (403)
  catchall honeypot: every path answers the account file (the control must suppress it)
GSXML_DIR: GetSimple folder, default ""; other paths answer 404 (catchall answers everywhere).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GSXML_MODE", "patched")
DIR = os.environ.get("GSXML_DIR", "")
XML = ('<?xml version="1.0" encoding="UTF-8"?>\n<item><USR>admin</USR>'
       '<PWD>0123456789abcdef0123456789abcdef01234567</PWD><EMAIL>a@example.test</EMAIL></item>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            self._send(200, XML, "text/xml")
        elif path.startswith(DIR + "/data/other/"):
            if MODE == "vuln" and path == DIR + "/data/other/user.xml":
                self._send(200, XML, "text/xml")
            elif MODE == "vuln":
                self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            else:
                self._send(403, "<html><body><h1>Forbidden</h1></body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
