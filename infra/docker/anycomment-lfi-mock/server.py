#!/usr/bin/env python3
"""AnyComment mock. AC_MODE: vuln (0.3.6), patched (0.3.7), other (another plugin), catchall (the readme of
another plugin and the same page for every other request). AC_MODE_VERSION overrides the announced version."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("AC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/anycomment/readme.txt":
            name = "Another Plugin" if MODE in ("other", "catchall") else "AnyComment"
            version = os.environ.get("AC_MODE_VERSION", "0.3.6" if MODE != "patched" else "0.3.7")
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
