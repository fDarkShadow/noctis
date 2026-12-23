#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NGINX_UI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        key = [("X-Backup-Security", "q" * 43 + "=:" + "r" * 22 + "==")]
        if MODE == "echo":
            self._send(200, "PK\x03\x04", "application/zip", key)
        elif MODE == "vuln" and self.path == "/api/backup":
            self._send(206, "PK\x03\x04", "application/zip", key)
        elif self.path == "/api/backup":
            self._send(403, '{"message":"Authorization failed"}', "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
