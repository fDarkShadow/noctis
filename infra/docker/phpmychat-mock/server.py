#!/usr/bin/env python3
"""phpMyChat setup.php3 mock. PHPMYCHAT_MODE: vuln (setup page shows C_DB_* settings), patched (404).
PHPMYCHAT_DIR: directory of the app (default "", e.g. /chat)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHPMYCHAT_MODE", "patched")
APPDIR = os.environ.get("PHPMYCHAT_DIR", "")
SETUP = (b"<html><body><form>C_DB_NAME <input name=C_DB_NAME value=chat> C_DB_USER <input name=C_DB_USER value=root> "
         b"C_DB_PASS <input name=C_DB_PASS value=secret></form></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "vuln" and self.path.split("?")[0] == APPDIR + "/setup.php3":
            return self._send(200, SETUP)
        self._send(404, b"Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
