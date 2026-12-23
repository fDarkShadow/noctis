#!/usr/bin/env python3
"""Keep Backup Daily readme.txt. Modes: vuln (2.1.3), patched (2.1.4), other (another plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KBD_MODE", "patched")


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
        if self.path == "/wp-content/plugins/keep-backup-daily/readme.txt":
            name = "Another Backup" if MODE == "other" else "Keep Backup Daily"
            version = "2.1.4" if MODE == "patched" else "2.1.3"
            self._send(200, "\ufeff=== " + name + " ===\r\nContributors: x\r\nStable tag: " + version + "\r\n")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
