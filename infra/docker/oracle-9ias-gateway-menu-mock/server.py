#!/usr/bin/env python3
"""Oracle 9iAS mod_plsql admin menu mock. O9IAS_GW_MODE: vuln (/pls/portal30/admin_/ shows the menu), patched (404),
echo (every /pls/portal30/ page shows it -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("O9IAS_GW_MODE", "patched")
PAGE = b"<html><head><title>Gateway Configuration Menu</title></head><body>DADs</body></html>\n"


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
        if MODE == "echo" and path.startswith("/pls/portal30/"):
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/pls/portal30/admin_/":
            return self._send(200, PAGE)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
