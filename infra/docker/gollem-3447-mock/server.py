#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GOLLEM_MODE", "patched")
DIR = os.environ.get("GOLLEM_DIR", "/gollem")

CHANGES_OLD = """------
v1.1.1
------

[jan] Fix a display problem.


------
v1.1
------

[jan] Initial release.
"""
CHANGES_NEW = """-------
v1.1.2
-------

[jan] SECURITY: Fix XSS in the file viewer.


------
v1.1.1
------

[jan] Fix a display problem.
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "echo":
            # a catch-all server that serves a vulnerable-looking change log everywhere
            self._send(200, CHANGES_OLD, "text/plain")
        elif p in (DIR + "/", DIR):
            self._send(200, "<html><head><title>Gollem</title></head><body>Gollem login</body></html>")
        elif p == DIR + "/docs/CHANGES":
            self._send(200, CHANGES_OLD if MODE == "vuln" else CHANGES_NEW, "text/plain")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
