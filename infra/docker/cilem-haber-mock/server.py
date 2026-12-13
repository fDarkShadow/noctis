#!/usr/bin/env python3
"""Cilem Haber database disclosure mock (no CVE).

CLH_MODE
  vuln      /cilemhaber/www/default.asp is a Cilem Haber page; /cilemhaber/db/cilemhaber.mdb returns an Access file
  patched   the db directory is denied (403)
  catchall  every path returns a page mentioning cilemhaber and an Access header (the random-name control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CLH_MODE", "patched")
PAGE = "<html><title>cilemhaber</title></html>"
MDB = "\x00\x01\x00\x00Standard Jet DB\x00"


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
        if MODE == "catchall":
            return self._send(200, PAGE + MDB)
        if self.path == "/cilemhaber/www/default.asp":
            return self._send(200, PAGE)
        if self.path == "/cilemhaber/db/cilemhaber.mdb":
            return self._send(200, MDB) if MODE == "vuln" else self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
