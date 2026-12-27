#!/usr/bin/env python3
"""Mock of a WordPress site for CVE-2024-13924: vuln, patched or other (no plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
DIR = os.environ.get("MOCK_DIR", "")
README = "=== Starter Templates by FancyWP ===\nStable tag: %s\n" % ("2.0.1" if MODE == "patched" else "2.0.0")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "other":
            self._send(404, "Not Found")
            return
        if path == DIR + "/wp-content/plugins/starter-templates/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
