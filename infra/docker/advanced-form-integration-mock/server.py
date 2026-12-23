#!/usr/bin/env python3
"""WordPress serving the Advanced Form Integration README.txt: 2.9.0 (vuln), 2.10.0 (patched), or another plugin's readme (other)."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AFI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path != "/wp-content/plugins/advanced-form-integration/README.txt":
            self._send(404, "Not found", "text/plain")
            return
        if MODE == "other":
            title, who, tag = "Another Forms Plugin", "someone", "1.0.0"
        else:
            title = "Advanced Form Integration \u2014 Connect Forms to 300+ Apps"
            who, tag = "afisupport, nasirahmed, freemius", "2.9.0" if MODE == "vuln" else "2.10.0"
        self._send(200, "=== %s ===\nContributors: %s\nStable tag: %s\n" % (title, who, tag), "text/plain; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
