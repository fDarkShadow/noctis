#!/usr/bin/env python3
"""Telesquare SDT-CS3B1 WebDAV upload mock (CVE-2017-20224).

TSWD_MODE
  vuln      login page + PUT/GET/DELETE of files in memory
  patched   login page, WebDAV methods refused (405)
  other     same WebDAV behaviour on a server that is not the router
  echo      every GET returns 200 with the login page (the absent-file check must stop the test)
  noserve   PUT answers 201 but the file is never served
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("TSWD_MODE", "patched")
FILES = {}
LOGIN = "<html><head><title>Login to SDT-CS3B1</title></head><body><input type='hidden' value='login'></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo" or self.path == "/":
            return self._send(200, "<title>Welcome</title>" if MODE == "other" else LOGIN)
        if self.path in FILES:
            return self._send(200, FILES[self.path], "text/plain")
        self._send(404, "Not Found")

    def do_PUT(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "patched":
            return self._send(405, "Method Not Allowed")
        if MODE == "noserve":
            return self._send(201)
        code = 200 if self.path in FILES else 201
        FILES[self.path] = data
        self._send(code)

    def do_DELETE(self):
        if MODE == "patched":
            return self._send(405, "Method Not Allowed")
        self._send(204 if FILES.pop(self.path, None) is not None else 404)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
