#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# NOTICEBOARD_MODE: vuln (1.0), patched (other release), echo (every path answers the version text)
MODE = os.environ.get("NOTICEBOARD_MODE", "patched")
DIR = os.environ.get("NOTICEBOARD_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        text = "<html><title>Notice Board</title><body>Notice Board <span>>Version 1.0</span></body></html>"
        if MODE == "echo":
            return self._send(200, text)
        if self.path == DIR + "/index.php":
            if MODE == "vuln":
                return self._send(200, text)
            return self._send(200, "<html><title>Notice Board</title><body>Notice Board <span>>Version 2.1</span></body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
