#!/usr/bin/env python3
"""Grandstream GXP phone web UI mock.

GXP_MODE:
  vuln       /login.htm carries the gnkey token; /dologin.htm accepts P2=admin (and 123) with the right token
  patched    default passwords rejected (login page again)
  acceptall  honeypot: any password is accepted (the random-password control must suppress the finding)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("GXP_MODE", "patched")
KEY = "0b82c4"
LOGIN = "<html><body><form action=dologin.htm><input name=\"gnkey\" type=hidden value=%s>Password:<input name=P2></form></body></html>" % KEY
CONFIG = "<html><body>Basic Settings<br>End User Password: ****<br>PPPoE account ID: <br>PPoE password: </body></html>"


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
        if self.path == "/login.htm":
            self._send(200, LOGIN)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
        pw = data.get("P2", [""])[0]
        key = data.get("gnkey", [""])[0]
        if self.path == "/dologin.htm" and key == KEY and (MODE == "acceptall" or (MODE == "vuln" and pw in ("admin", "123"))):
            self._send(200, CONFIG)
        else:
            self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
