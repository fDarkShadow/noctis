#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: changelog of 2.0.0; patched: of 2.0.1; rc: 2.0 RC 3 (outside the range); other: no changelog.
MODE = os.environ.get("CHAMILO_MODE", "patched")
TOP = {"vuln": "Chamilo 2.0 stable - Cadbury, 2026-04-13", "patched": "Chamilo 2.0.1 - Blackford, 2026-05-08",
       "rc": "Chamilo 2.0 RC 3 - Axium, 2026-04-02"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/documentation/changelog.html" and MODE in TOP:
            body = "<h1>%s</h1>\n<h1>Chamilo 2.0 stable - Cadbury, 2026-04-13</h1>\n" % TOP[MODE]
            return self._send(200, body, "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
