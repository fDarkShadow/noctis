#!/usr/bin/env python3
"""Gate One web terminal detection mock (no CVE).

GET /auth?next=%2F  issues a gateone_user cookie, GET / (with the cookie) serves the front page.

GODT_MODE
  vuln     cookie issued, front page carries the markers
  patched  /auth is not served (404), no cookie
  echo     every path with the cookie returns the page (control must suppress it)
  partial  cookie issued, but the front page has no Gate One markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GODT_MODE", "patched")
PAGE = '<html><head><title>Gate One</title></head><body><div id="gateone"></div><script>GateOne.init();</script></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        has_cookie = "gateone_user=" in self.headers.get("Cookie", "")
        if MODE == "patched":
            return self._send(404, "Not found")
        if path == "/auth":
            return self._send(200, "<html>auth</html>", [("Set-Cookie", "gateone_user=abc123; Path=/")])
        if has_cookie and (path == "/" or MODE == "echo"):
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
