#!/usr/bin/env python3
"""GW Security IP camera default-credentials mock.

GWSEC_CAM_MODE:
  vuln     Basic admin:888888 or admin:admin gets the OK status on /ISAPI/Security/userCheck
  patched  every Basic login is refused (401)
  echo     honeypot: the OK status is served to everyone
  anybasic honeypot: any Basic login is accepted, requests without one are refused
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GWSEC_CAM_MODE", "patched")
OK = '<?xml version="1.0" encoding="UTF-8"?>\n<userCheck><statusValue>200</statusValue><statusString>OK</statusString></userCheck>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/xml")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        a = self.headers.get("Authorization", "")
        if not a.startswith("Basic "):
            return False
        try:
            if MODE == "anybasic":
                return True
            return base64.b64decode(a[6:]).decode() in ("admin:888888", "admin:admin")
        except Exception:
            return False

    def do_GET(self):
        if self.path == "/ISAPI/Security/userCheck":
            if MODE == "echo" or (MODE in ("vuln", "anybasic") and self._authed()):
                return self._send(200, OK)
            return self._send(401, "<error>Unauthorized</error>", {"WWW-Authenticate": 'Basic realm="IPCamera"'})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
