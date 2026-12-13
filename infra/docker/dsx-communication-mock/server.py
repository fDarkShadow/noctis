#!/usr/bin/env python3
"""DSX communication device mock — HTTP Basic default credentials on /communication.html.

DSX_MODE
  vuln     master/master and 123456/123456 are accepted; anything else gets 401
  patched  every login gets 401
  anyauth  every Basic login is accepted (the control must keep it clean)
  open     the page needs no authentication (the unauthenticated gate must keep it clean)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DSX_MODE", "patched")
PAGE = "<html><head><title>DSX Access Systems, Inc.</title></head><body><h1 id=\"dsxTitle\">Communication</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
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
        if self.path != "/communication.html":
            return self._send(404, "Not found")
        if MODE == "open":
            return self._send(200, PAGE)
        auth = self.headers.get("Authorization") or ""
        ok = False
        if auth.startswith("Basic "):
            try:
                cred = base64.b64decode(auth[6:]).decode()
            except Exception:
                cred = ""
            ok = MODE == "anyauth" or (MODE == "vuln" and cred in ("master:master", "123456:123456"))
        if ok:
            return self._send(200, PAGE)
        self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="DSX"'})

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
