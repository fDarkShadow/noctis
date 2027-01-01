#!/usr/bin/env python3
"""diskover-web CE (CVE-2025-50984). Modes (DISKOVER_MODE): vuln (2.3.0, errors displayed), quiet (2.3.0, errors hidden),
patched (2.3.5), other (another product returning the same error). The mock stores nothing."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl

from mocklib import serve

MODE = os.environ.get("DISKOVER_MODE", "patched")
VERSION = "2.3.5" if MODE == "patched" else "2.3.0"
LOGIN = ('<html><head><title>diskover ce &mdash; Login</title></head><body>'
         '<p class="version">v%s community edition (ce)</p></body></html>')
SQL_ERROR = ("<b>Fatal error</b>:  Uncaught Exception: Tried to update a non-existent config setting. in "
             "/var/www/diskover-web/src/diskover/ConfigDatabase.php:180")
TYPE_ERROR = "<b>Fatal error</b>:  Uncaught TypeError: explode(): Argument #2 ($string) must be of type string"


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
        if MODE == "other":
            self._send(200, "<html><title>Login</title></html>")
        elif self.path == "/login.php":
            self._send(200, LOGIN % VERSION)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        names = [k for k, _ in parse_qsl(body, keep_blank_values=True)]
        if MODE == "other":
            self._send(200, SQL_ERROR)
        elif self.path != "/settings_process.php":
            self._send(404, "Not found")
        elif MODE == "quiet":
            self._send(500, "")
        elif MODE == "vuln" and len(names) > 1 and "'" in names[1]:
            self._send(200, SQL_ERROR)
        else:
            self._send(200, TYPE_ERROR)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
