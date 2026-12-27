#!/usr/bin/env python3
# Mock of the System Dashboard WordPress plugin: its package ships README.md, no readme.txt.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("SD_MODE", "patched") == "vuln"
OTHER = os.environ.get("SD_MODE") == "other"
PREFIX = os.environ.get("SD_PREFIX", "")
VERSION = os.environ.get("SD_VERSION") or ("2.8.14" if VULN_MODE else "2.8.15")
README = PREFIX + "/wp-content/plugins/system-dashboard/README.md"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != README:
            return self._send(404, "Not found")
        if OTHER:
            return self._send(200, "# Another Plugin\n\nStable tag: 1.0.0\n")
        self._send(200, f"# System Dashboard\n\nContributors: qriouslad  \nTested up to: 6.4.1  \nStable tag: {VERSION}  \n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
