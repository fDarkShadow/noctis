#!/usr/bin/env python3
"""Penci Soledad Data Migrator mock for CVE-2024-3551.

MOCK_MODE: vuln (1.3.0), patched (1.3.1), other (another plugin's readme at the same path), absent.
"""
import os

from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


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
        if MODE == "absent" or self.path != "/wp-content/plugins/penci-data-migrator/readme.txt":
            return self._send(404, "Not found")
        name = "Other Importer" if MODE == "other" else "Penci Soledad Data Migrator"
        version = "1.3.1" if MODE == "patched" else "1.3.0"
        self._send(200, "=== " + name + " ===\nStable tag: " + version + "\n")


if __name__ == "__main__":
    serve(Handler, Server)
