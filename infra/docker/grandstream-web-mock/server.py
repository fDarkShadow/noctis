#!/usr/bin/env python3
"""Grandstream web UI mock (/cgi-bin/login + /cgi-bin/dologin).

GSWEB_MODE:
  vuln       admin:admin (with the page's session_token) and the end-user password 123 are accepted
  patched    default passwords rejected (login page again)
  acceptall  honeypot: any password is accepted (the random-password control must suppress the finding)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("GSWEB_MODE", "patched")
ADMIN_PW = os.environ.get("GSWEB_ADMIN_PW", "admin")  # set another value: only the end-user password 123 works
TOKEN = "a1B2c3D4e5"
LOGIN = ("<html><body><form action=dologin method=post><input name=\"session_token\" type=hidden value=\"%s\">"
         "<input name=username><input name=P2></form></body></html>" % TOKEN)
SETTINGS = "<html><body><b>BASIC SETTINGS</b> <b>ADVANCED SETTINGS</b> <b>Software Version: </b>1.0.8.5</body></html>"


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
        if self.path == "/cgi-bin/login":
            self._send(200, LOGIN)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
        pw = data.get("P2", [""])[0]
        user = data.get("username", [""])[0]
        tok = data.get("session_token", [""])[0]
        ok = False
        if self.path == "/cgi-bin/dologin":
            if MODE == "acceptall":
                ok = True
            elif MODE == "vuln":
                ok = (user == "admin" and pw == ADMIN_PW and tok == TOKEN) or (not user and pw == "123")
        self._send(200, SETTINGS if ok else LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
