#!/usr/bin/env python3
"""Sambar mock — /session/login with the built-in passwordless accounts.

SAMBAR_MODE:
  vuln     admin / billy-bob / anonymous with an empty RCpwd get the Document Manager page; others get the login page
  patched  every login gets the relogin page
  always   every login returns the Document Manager page (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SAMBAR_MODE", "patched")
DEFAULT = ("admin", "billy-bob", "anonymous")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/session/login":
            return self._send(404, "Not found")
        n = int(self.headers.get("Content-Length", "0"))
        q = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        user = q.get("RCuser", [""])[0]
        pwd = q.get("RCpwd", [""])[0]
        if MODE == "always" or (MODE == "vuln" and user in DEFAULT and pwd == ""):
            self._send(200, "<html><title>Sambar Server Document Manager</title><body>/</body></html>")
        else:
            self._send(200, "<html><title>Sambar Server Relogin</title><body>login failed</body></html>")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
