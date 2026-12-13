#!/usr/bin/env python3
"""Feng Office 1.7.2 mock — public/upgrade/templates/layout.php path disclosure (CVE-2011-3738).

FENG_MODE:
  vuln     requesting the template directly gives PHP's fatal error for the
           undefined clean() function, quoting the file path.
  patched  the template directory is not reachable (404).
FENG_DIR: install folder (default /fengoffice; "" = web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("FENG_MODE", "patched") == "vuln"
FENG_DIR = os.environ.get("FENG_DIR", "/fengoffice").rstrip("/")
TEMPLATE = FENG_DIR + "/public/upgrade/templates/layout.php"
FS_PATH = "/var/www/html" + TEMPLATE

FATAL = (
    "<br />\n<b>Fatal error</b>:  Call to undefined function clean() in "
    "<b>%s</b> on line <b>7</b><br />\n" % FS_PATH
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if VULN and path == TEMPLATE:
            self._send(200, FATAL)
        elif path == (FENG_DIR or "/") or path == FENG_DIR + "/index.php":
            self._send(200, "<html><title>Feng Office</title></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
