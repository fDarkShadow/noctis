#!/usr/bin/env python3
"""Horde test.php disclosure mock under /horde. HORDE_TP_MODE: vuln (/horde/test.php shows phpinfo + Horde Version),
patched (404), echo (every /horde/*.php page shows it -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("HORDE_TP_MODE", "patched")
PAGE = b"<html><h1>PHP Version 5.2.17</h1><table><tr><td>Horde Version</td><td>3.3.12</td></tr></table></html>\n"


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
        if MODE == "echo" and path.startswith("/horde/") and path.endswith(".php"):
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/horde/test.php":
            return self._send(200, PAGE)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
