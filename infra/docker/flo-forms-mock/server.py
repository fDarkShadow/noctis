#!/usr/bin/env python3
"""Flo Forms - Easy Drag & Drop Form Builder readme: vuln announces 1.0.42, patched 1.0.43; MOCK_MODE=other serves another plugin's readme."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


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
        if self.path == "/wp-content/plugins/flo-forms/README.txt":
            if MODE == "other":
                return self._send(200, "=== Flow Forms ===\nStable tag: 1.0.0\n")
            tag = "1.0.42" if MODE == "vuln" else "1.0.43"
            return self._send(200, "=== Flo Forms - Easy Drag & Drop Form Builder ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n" % (tag, tag))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
