#!/usr/bin/env python3
"""Siemens Gigaset SX762 web interface default-password mock.

Like the device, a successful login opens the administration pages to the source address (no cookie).

GIGASET_SX762_MODE:
  vuln     the password admin opens /UE/advanced.html
  patched  the factory password is refused
  anypass  honeypot: every password is accepted (the random-password control must discard it)
  echo     honeypot: /UE/advanced.html shows the menu to everyone (the baseline must discard it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("GIGASET_SX762_MODE", "patched")
LOGIN = '<html><body><form action="/UE/ProcessForm" method="post"><input type="password" name="your_password"></form></body></html>'
MENU = '<html><body><a href="security.html">Security</a> <a href="status.html">Status</a> <a href="logoff.html">Log Off</a></body></html>'
STATE = {}  # per listening port: HTTP and HTTPS are separate devices for the check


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

    def do_GET(self):
        if self.path == "/UE/welcome_login.html":
            return self._send(200, LOGIN)
        if self.path == "/UE/advanced.html":
            if MODE == "echo" or STATE.get(self.server.server_port, False):
                return self._send(200, MENU)
            return self._send(200, LOGIN)
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if self.path == "/UE/ProcessForm":
            pw = form.get("your_password", [""])[0]
            STATE[self.server.server_port] = MODE == "anypass" or (MODE == "vuln" and pw == "admin")
            return self._send(200, LOGIN)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
