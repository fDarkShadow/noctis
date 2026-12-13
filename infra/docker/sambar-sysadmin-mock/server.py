#!/usr/bin/env python3
"""Sambar /sysadmin mock. SAMBAR_SYS_MODE: vuln (/sysadmin/dbms/dbms.htm answers 403 naming Sambar), patched (404),
echo (every /sysadmin/ path answers that 403 -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SAMBAR_SYS_MODE", "patched")
PAGE = b"<html><body><h1>403 Forbidden</h1>Sambar Server: access restricted</body></html>\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "SAMBAR"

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
        path = self.path.split("?")[0].lower()
        if MODE == "echo" and path.startswith("/sysadmin/"):
            return self._send(403, PAGE)
        if MODE == "vuln" and path == "/sysadmin/dbms/dbms.htm":
            return self._send(403, PAGE)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
