#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("HPPM_MODE", "patched")  # vuln | patched | always


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if self.path.split("?")[0] != "/goform/formLogin":
            return self._send(404, "Not found")
        ok = form.get("Login", [""])[0] == "admin" and form.get("Password", [""])[0] == "admin"
        if MODE == "always" or (MODE == "vuln" and ok):
            return self._send(200, "<script>top.location.href = '/Contents/index.asp';</script>")
        self._send(200, "<html>Login failed</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
