#!/usr/bin/env python3
import os
import json
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("ACER_MODE", "patched") == "vuln"
VARIANT = os.environ.get("ACER_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        log = "[login] web user=admin password=Noctis-Mock-1\n[telnet] user=root password=Noctis-Mock-2\n"
        if VARIANT == "catchall":
            self._send(200, log, "text/plain")
        elif self.path == "/acer_cgi.log" and VARIANT == "html":
            self._send(200, "<html><body><form>user password=x</form></body></html>")
        elif self.path == "/acer_cgi.log" and VULN:
            self._send(200, log, "text/plain")
        elif self.path == "/acer_cgi.log":
            self._send(403, "Forbidden")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
