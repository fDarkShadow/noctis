#!/usr/bin/env python3
"""BugPort index page mock (version banner of the project information page).

BP_MODE
  vuln      /bugport/php/index.php carries "BugPort v1.12" (a release with the attachment handling flaw)
  patched   the same page carries "BugPort v1.14" (not in the affected range)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BP_MODE", "patched")
VER = "1.14" if MODE == "patched" else "1.12"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        page = "<html><head><title>My Project Information - BugPort v%s</title></head><body>Projects</body></html>" % VER
        if self.path == "/bugport/php/index.php":
            return self._send(200, page)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
