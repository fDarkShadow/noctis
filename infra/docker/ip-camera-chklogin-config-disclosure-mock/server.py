#!/usr/bin/env python3
"""IP camera chklogin.cgi configuration file disclosure mock.

CHKLOGIN_MODE:
  vuln     chklogin.cgi?file=config.ini returns the camera configuration, other files an error
  patched  chklogin.cgi requires a login (401)
  echo     honeypot: every path returns a configuration-like page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CHKLOGIN_MODE", "patched")
CFG = "[Camera]\nName_Camera=cam01\nAdm_ID=admin\nAdm_PW=noctis-not-a-secret\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        f = parse_qs(u.query).get("file", [""])[0]
        if MODE == "echo":
            return self._send(200, CFG)
        if u.path != "/cgi-bin/chklogin.cgi":
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, CFG) if f == "config.ini" else self._send(404, "No such file")
        self._send(401, "Authorization required")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
