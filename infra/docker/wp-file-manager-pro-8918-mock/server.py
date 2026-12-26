#!/usr/bin/env python3
"""File Manager Pro readme mock (CVE-2024-8918).

FMP_MODE
  vuln     announces 8.3.9
  patched  announces 8.3.10
  other    no File Manager Pro"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FMP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        if MODE != "other" and self.path == "/wp-content/plugins/wp-file-manager-pro/readme.txt":
            version = "8.3.10" if MODE.startswith("patched") else "8.3.9"
            self._send(200, "=== File Manager Pro ===\nContributors: mock\nStable tag: " + version + "\n", "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
