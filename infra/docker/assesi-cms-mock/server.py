#!/usr/bin/env python3
"""Assesi CMS: vereadores.php puts its bg parameter into a query unescaped.

ASSESI_MODE:
  vuln         a quote in "bg" makes the database error (with the injected text) appear
  patched      bg is cast to an integer, no error is ever shown
  alwayserror  every vereadores.php request prints the same SQL error (control must reject it)
ASSESI_DIR  application folder, default "" (web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("ASSESI_MODE", "patched")
DIR = os.environ.get("ASSESI_DIR", "")
LOGIN = "<html><head><title>Assesi</title></head><body><h1>Assesi CMS</h1><p>Welcome</p></body></html>"
ERR = ("<b>Warning</b>: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server "
       "version for the right syntax to use near '%s' at line 1 in <b>/var/www/vereadores.php</b> on line 9")
OK = "<html><body>Council members</body></html>"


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
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        ident = params.get("bg", "")
        if parts.path == DIR + "/index.php":
            self._send(200, LOGIN)
        elif parts.path != DIR + "/vereadores.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        elif MODE == "alwayserror":
            self._send(200, ERR % ident)
        elif MODE == "vuln" and "'" in ident:
            self._send(200, ERR % ident)
        else:
            self._send(200, OK)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
