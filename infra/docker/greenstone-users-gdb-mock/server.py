#!/usr/bin/env python3
# Mock for the Greenstone etc/users.gdb disclosure.
#
# GS_MODE
#   vuln    : etc/users.gdb is served.
#   patched : the etc directory answers 403.
#   partial : a 200 file without the credential elements.
#   any     : every path answers 200 with a generic page.
# GS_DIR  install folder, default "/gsdl" ("" = web root); other paths answer 404 (any answers everywhere).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GS_MODE", "patched")
DIR = os.environ.get("GS_DIR", "/gsdl")
GDB = "<users><user><username>admin</username><password>placeholder</password><groups>administrator</groups></user></users>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "any":
            return self._send(200, "<html><body>Welcome</body></html>")
        if urlsplit(self.path).path != DIR + "/etc/users.gdb":
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, GDB)
        if MODE == "partial":
            return self._send(200, "<users></users>")
        self._send(403, "Forbidden")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
