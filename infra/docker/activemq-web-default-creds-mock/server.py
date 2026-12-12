#!/usr/bin/env python3
"""Apache ActiveMQ web console default credentials mock (no CVE).

AMQWEB_MODE:
  vuln     /admin/ needs Basic auth; admin:admin is accepted
  user     /admin/ needs Basic auth; user:user is accepted (admin:admin is not)
  open     /admin/ answers the console without any login
  patched  /admin/ needs Basic auth; only a strong account works (defaults refused)
  echo     honeypot: 401 without credentials, but 200 with a console-like page for ANY credentials
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AMQWEB_MODE", "patched")
PAGE = "<html><head><title>Apache ActiveMQ Console</title></head><body>Welcome</body></html>"


def creds(auth):
    if not auth.startswith("Basic "):
        return None
    try:
        return base64.b64decode(auth[6:]).decode()
    except Exception:
        return None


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
        if self.path.split("?", 1)[0] != "/admin/":
            self._send(404, "<html><body>Not Found</body></html>")
            return
        c = creds(self.headers.get("Authorization", ""))
        ok = (MODE == "open"
              or (MODE == "vuln" and c == "admin:admin")
              or (MODE == "user" and c == "user:user")
              or (MODE == "echo" and c is not None))
        if ok:
            self._send(200, PAGE)
        else:
            self._send(401, "Unauthorized", {"WWW-Authenticate": 'basic realm="ActiveMQRealm"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
