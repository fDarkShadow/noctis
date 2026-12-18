#!/usr/bin/env python3
"""PHP backup file disclosure mock.

BACKUP_MODE:
  vuln     /wp-config.php.bak and /config.php~ serve PHP source; /config.php is executed (empty body)
  patched  backup copies are denied (403); /config.php answers an empty 200
  echo     honeypot: every path answers a PHP source body
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("BACKUP_MODE", "patched")
SRC = "<?php\ndefine('DB_NAME', 'wp');\ndefine('DB_PASSWORD', 's3cret');\n"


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, SRC)
        if path == "/config.php":
            return self._send(200, "", "text/html")
        if MODE == "vuln" and path in ("/wp-config.php.bak", "/config.php~"):
            return self._send(200, SRC)
        if path.endswith((".bak", "~")):
            return self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
