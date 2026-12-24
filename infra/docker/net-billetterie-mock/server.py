#!/usr/bin/env python3
"""Net-Billetterie login form mock.

NETBILLETTERIE_MODE
  vuln       the login field is run as SQL: the XPath probe prints the database error.
  patched    the value is escaped: the login simply fails.
  reflect    not this bug: the submitted value is echoed back, never executed.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("NETBILLETTERIE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", server=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    PATH = "/net-billetterie/login.inc.php"
    PAGE = ('<html><body><h1>Net-Billetterie</h1><form action="login.inc.php" name="login" method="post"><input type="text" name="login"><input type="password" name="pass"></form></body></html>')

    def do_GET(self):
        if self.path == self.PATH:
            self._send(200, self.PAGE)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        if self.path != self.PATH:
            self._send(404, "Not found", "text/plain")
            return
        length = int(self.headers.get("Content-Length", "0"))
        value = parse_qs(self.rfile.read(length).decode()).get("login", [""])[0]
        if MODE == "vuln" and "extractvalue(1,concat(0x7e,7331*9973))" in value:
            self._send(200, "XPATH syntax error: '~73112063'")
        elif MODE == "reflect":
            self._send(200, "Unknown user " + value)
        else:
            self._send(200, "<h1>Mauvais identifiant ou mot de passe</h1>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
