#!/usr/bin/env python3
"""Modicon M340 web server mock (HTTP Basic on /secure/).

M340_MODE:
  vuln       USER:USER is accepted; no or wrong credentials answer 401 + WWW-Authenticate
  patched    default account removed: everything under /secure/ answers 401
  acceptall  honeypot: any Basic credentials are accepted (the random-credentials control must suppress the finding)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("M340_MODE", "patched")
PAGE = "<html><head><title>Passwords modification</title></head><body>Modicon M340</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.path.startswith("/secure/embedded/http_passwd_config.htm"):
            return self._send(404, "Not found")
        auth = self.headers.get("Authorization", "")
        ok = False
        if auth.startswith("Basic "):
            try:
                cred = base64.b64decode(auth[6:]).decode()
            except Exception:
                cred = ""
            ok = MODE == "acceptall" or (MODE == "vuln" and cred == "USER:USER")
        if ok:
            self._send(200, PAGE)
        else:
            self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="M340"'})

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
