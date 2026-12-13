#!/usr/bin/env python3
"""WordPress Count per Day plugin notes.php mock.

CPD_MODE
  vuln     notes.php answers the plugin page (title CountPerDay); other paths 404
  patched  plugin absent: every path 404
  blanket  every path answers the plugin page (the absent-file control must catch it)
"""
import os
from urllib.parse import urlparse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CPD_MODE", "patched")
PAGE = "<html><head><title>CountPerDay - Notes</title></head><body><form method=\"post\"><textarea name=\"note\"></textarea></form></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        p = urlparse(self.path).path
        if MODE == "blanket":
            return self._send(200, PAGE)
        if MODE == "vuln" and p.endswith("/wp-content/plugins/count-per-day/notes.php"):
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
