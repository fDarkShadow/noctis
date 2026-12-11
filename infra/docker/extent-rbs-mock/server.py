#!/usr/bin/env python3
# Mock for CVE-2000-1036 — Extent RBS ISP 2.5 newuser Image parameter traversal.
# Reconstructed from the NVD description / public advisory: /newuser serves the
# file named by "Image" relative to an images folder, with no ../ filtering.
#
# RBS_MODE
#   vuln    : file read (the Access database holds the SystemErrorsPerHour table).
#   patched : "../" rejected.
#   blanket : database content on every /newuser request.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("RBS_MODE", "patched")
BASE = "/rbs/web/images"
FILES = {"/rbs/database/rbsserv.mdb": "\x00\x01\x00\x00Standard Jet DB\x00SystemErrorsPerHour\x00Users\x00"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/newuser":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        img = dict(parse_qsl(u.query, keep_blank_values=True)).get("Image", "")
        if MODE == "blanket":
            self._send(200, FILES["/rbs/database/rbsserv.mdb"])
            return
        if MODE == "patched" and ".." in img:
            self._send(200, "<html><body>New user signup</body></html>")
            return
        data = FILES.get(posixpath.normpath(BASE + "/" + img))
        self._send(200, data if data else "<html><body>New user signup</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
