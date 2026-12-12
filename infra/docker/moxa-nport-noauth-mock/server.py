#!/usr/bin/env python3
"""Moxa NPort web console without a password mock.

MOXANOAUTH_MODE:
  vuln     /main.htm shows the console, other pages 404
  patched  /main.htm asks for the password (401)
  echo     honeypot: every path shows the console page (the control must discard it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MOXANOAUTH_MODE", "patched")
PAGE = ("<html><body><h1>Basic Settings</h1><table><tr><td>Model Name</td><td>NPort 5110</td></tr>"
        "<tr><td>MAC Address</td><td>00:90:E8:00:00:01</td></tr></table></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, PAGE)
        if self.path == "/main.htm":
            if MODE == "vuln":
                return self._send(200, PAGE)
            return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="NPort"'})
        self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
