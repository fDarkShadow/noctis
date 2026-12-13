#!/usr/bin/env python3
"""Mock for the uHTTP Server directory traversal.

UHTTP_MODE
  vuln      : /../ segments climb out of the docroot; /etc/passwd is served.
  patched   : any path with ".." answers 404.
  blanket   : the passwd content for every request.
  nobrand   : traversal works but the Server header is not uhttps.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("UHTTP_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "uhttps" if MODE != "nobrand" else "other"
    sys_version = ""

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
        path = self.path.split("?")[0]
        if MODE == "blanket":
            self._send(200, PASSWD)
        elif MODE in ("vuln", "nobrand") and posixpath.normpath("/www/" + path.lstrip("/")) == "/etc/passwd":
            self._send(200, PASSWD)
        elif path == "/":
            self._send(200, "uHTTP")
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
