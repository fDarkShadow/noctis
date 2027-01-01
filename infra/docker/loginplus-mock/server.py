#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve
from urllib.parse import parse_qs

# vuln: Loginplus active. patched: plugin absent. catchall: every POST answers 1.
MODE = os.environ.get("LOGINPLUS_MODE", "patched")
PREFIX = os.environ.get("LOGINPLUS_PREFIX", "")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        action = parse_qs(raw).get("action", [""])[0]
        if MODE == "catchall":
            self._send(200, "1", "text/html")
        elif self.path != PREFIX + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found", "text/html")
        elif MODE == "vuln" and action == "login_plus_deleteLogs":
            self._send(200, "1", "text/html")
        else:
            self._send(400, "0", "text/html")

    def do_GET(self):
        self._send(404, "Not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
