#!/usr/bin/env python3
"""SilverStripe dev/build path disclosure mock under /silverstripe. SSTRIPE_MODE: vuln (/dev/build/ shows the PHP
warning), patched (404 page), echo (every /dev/ path shows the warning -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SSTRIPE_MODE", "patched")
WARN = (b"<br />\n<b>Warning</b>:  Cannot modify header information - headers already sent (output started on "
        b"/var/www/silverstripe/framework/dev/DebugView.php:216) in <b>/var/www/silverstripe/framework/core/Director.php</b>"
        b" on line 120<br />\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "echo" and path.startswith("/silverstripe/dev/"):
            return self._send(200, WARN)
        if MODE == "vuln" and path == "/silverstripe/dev/build/":
            return self._send(200, WARN)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
