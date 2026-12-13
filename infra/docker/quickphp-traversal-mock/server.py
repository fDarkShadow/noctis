#!/usr/bin/env python3
"""QuickPHP directory traversal mock (no CVE).

QPH_MODE
  vuln      /..%2F x10 lists the drive root (boot.ini); other paths give 404
  patched   the traversal is rejected (404)
  catchall  every path returns a listing with boot.ini (the random-path control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("QPH_MODE", "patched")
LISTING = "Directory listing\r\nAUTOEXEC.BAT\r\nboot.ini\r\nWindows\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "QuickPHP/1.9.1"

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, LISTING)
        if MODE == "vuln" and self.path == "/" + "..%2F" * 10:
            return self._send(200, LISTING)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
