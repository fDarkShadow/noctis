#!/usr/bin/env python3
"""Frontend Dashboard readme mock. FD_MODE: vuln | patched | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/frontend-dashboard/readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 3.0.4\n")
            return self._send(200, "=== Frontend Dashboard ===\nStable tag: %s\n" % ("3.0.4" if MODE == "vuln" else "3.0.5"))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
