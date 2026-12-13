#!/usr/bin/env python3
"""SilverStream meta-data servlet mock. SSTREAM_MODE: vuln (/SilverStream/Meta/Tables/ lists tables), patched (404),
echo (every /SilverStream/Meta/ path lists them -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SSTREAM_MODE", "patched")
PAGE = b"_Name\t_DBProduct\t_Type\nCustomers\tOracle\tTABLE\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "echo" and path.startswith("/SilverStream/Meta/"):
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/SilverStream/Meta/Tables/":
            return self._send(200, PAGE)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
