#!/usr/bin/env python3
"""TP-Link router /fs/data/config.bin disclosure mock.

TPLINK_CFG_MODE:
  vuln     Server: TP-LINK HTTPD/1.0; /fs/data/config.bin returns the backup typed x-bin/octet-stream
  patched  same server banner; the backup needs a session (403)
  echo     honeypot: every path returns an x-bin/octet-stream body
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TPLINK_CFG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "TP-LINK HTTPD/1.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "echo":
            return self._send(200, b"\x00\x01backup", "x-bin/octet-stream")
        if path == "/":
            return self._send(200, b"<html>TP-LINK</html>")
        if path == "/fs/data/config.bin":
            if MODE == "vuln" and self.headers.get("X-Requested-With") == "XMLHttpRequest":
                return self._send(200, b"\x00\x01backup", "x-bin/octet-stream")
            return self._send(403, b"Forbidden")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
