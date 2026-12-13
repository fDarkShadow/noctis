#!/usr/bin/env python3
"""Huawei HG659 mock — static files under /lib/ with a single-pass "../" filter.

Vuln: "../" is removed once ("....//" collapses to "../"), the rest is normalised against
the web root, DEPTH (6) levels below /, so at least six "....//" + etc/passwd reach /etc/passwd. Patched: any ".." answers 404.
acceptall (HG659_MODE): honeypot answering a passwd file for every /lib/ request.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("HG659_MODE", "patched")
DEPTH = 6  # directories between / and the served /lib/ tree
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = self.path.split("?")[0]
        if not path.startswith("/lib/"):
            self._send(404, "Not found")
            return
        if MODE == "acceptall":
            self._send(200, PASSWD)
            return
        name = path[len("/lib/"):]
        if MODE == "vuln":
            name = name.replace("../", "")
            # The web root sits DEPTH levels below /: fewer sequences stay inside it.
            ups = name.count("../")
            full = posixpath.normpath("/" + "/".join(["x"] * DEPTH) + "/" + name)
            if ups >= DEPTH and full == "/etc/passwd":
                self._send(200, PASSWD)
            else:
                self._send(404, "Not found")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
