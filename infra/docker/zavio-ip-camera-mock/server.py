#!/usr/bin/env python3
"""Zavio IP camera web interface mock (default credentials admin / admin).

ZVC_MODE
  vuln      /information.htm needs HTTP Basic; admin:admin is accepted and the configuration script is returned
  patched   same page, but only a changed password is accepted (admin:admin gets 401)
  open      /information.htm is served to every request (no password protection: reported as such)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ZVC_MODE", "patched")
PAGE = "<script>var onloadFun = function(){}; // General.Network.PPPoE.Enabled&group=network</script>"
GOOD = "admin:admin" if MODE != "patched" else "admin:" + "S3cret-changed"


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
        if self.path != "/information.htm":
            return self._send(404, "Not found")
        if MODE == "open":
            return self._send(200, PAGE)
        auth = self.headers.get("Authorization", "")
        try:
            cred = base64.b64decode(auth.split(" ", 1)[1]).decode() if auth.startswith("Basic ") else ""
        except Exception:
            cred = ""
        if cred == GOOD:
            return self._send(200, PAGE)
        self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="IPCamera"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
