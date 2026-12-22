#!/usr/bin/env python3
# Mock for PHP Server Monitor 2.1.0 add-server form label reflection.
#
#   PSM_MODE=vuln    : POST index.php?type=servers with server_id=0 and an empty ip is refused
#                      (nothing stored) but the label is printed back unencoded.
#   PSM_MODE=patched : the label is HTML-encoded.
#   PSM_DIR=/monitor : application folder (default web root).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("PSM_MODE", "patched") == "vuln"
BASE = os.environ.get("PSM_DIR", "")
PAGE = "<html><head><title>PHP Server Monitor</title></head><body><h2>Add new?</h2>%s</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == BASE + "/index.php":
            return self._send(200, PAGE % "")
        self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length).decode("latin-1") if length else ""
        if self.path.split("?")[0] != BASE + "/index.php":
            return self._send(404, "<html><body>404 Not Found</body></html>")
        label = (parse_qs(body, keep_blank_values=True).get("label") or [""])[0]
        shown = label if VULN else html.escape(label)
        self._send(200, PAGE % ('<input name="label" value="">%s' % shown))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
