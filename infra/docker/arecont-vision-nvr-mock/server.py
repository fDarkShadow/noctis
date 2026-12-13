#!/usr/bin/env python3
"""Arecont Vision NVR get.cgi account mock (no CVE).

ARECONT_MODE
  vuln      /cgi-bin/get.cgi?account.admin.&account.user shows the admin account with an empty password
  patched   the admin password is set (the record differs) and the query asks for authentication
  catchall  every path returns the vulnerable record (the unknown-script control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ARECONT_MODE", "patched")
REC = '{"account.admin.id":["ok","admin","",""],"account.user":["ok","","",""]}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "catchall":
            self._send(200, REC)
        elif path == "/cgi-bin/get.cgi" and query == "account.admin.&account.user":
            if MODE == "vuln":
                self._send(200, REC)
            else:
                self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="NVR"')])
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
