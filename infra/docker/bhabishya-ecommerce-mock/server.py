#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("ECOMMERCE_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html", location=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/signup.php" and MODE != "other":
            return self._send(200, '<title>Electric-Shop</title><form action="includes/signup.inc.php" method="post">')
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if self.path != "/includes/signup.inc.php":
            return self._send(404, "Not found")
        injected = "UNION+SELECT" in body and "WHERE+1337%3D1337--" in body
        if MODE == "catchall" or (injected and MODE in ("vuln", "other")):
            return self._send(302, location="../signup.php?error=emailAlreadytaken")
        self._send(302, location="../signup.php?error=emptyInput")

if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
