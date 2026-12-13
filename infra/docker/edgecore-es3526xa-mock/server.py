#!/usr/bin/env python3
"""Edgecore ES3526XA manager mock: Basic-auth protected root page (no CVE).

EDGECORE_MODE
  vuln      admin:admin and guest:guest open the frameset page
  patched   only a strong password is accepted (factory accounts get 401)
  anyauth   accepts any Basic credentials (honeypot)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EDGECORE_MODE", "patched")
GOOD = {"admin:admin", "guest:guest"} if MODE == "vuln" else {"admin:Qx7!vK2#mR9p"}
PAGE = ("<html><frameset><frame name=\"cluster_info\" src=\"cluster_main.htm\">"
        "<frame src=\"cluster_link.htm\"></frameset></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        cred = ""
        if auth.startswith("Basic "):
            try:
                cred = base64.b64decode(auth[6:]).decode()
            except Exception:
                cred = ""
        if self.path == "/" and (MODE == "anyauth" and cred or cred in GOOD):
            return self._send(200, PAGE)
        self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="ES3526XA"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
