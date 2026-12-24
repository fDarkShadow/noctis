#!/usr/bin/env python3
"""ThinkPHP PATH_INFO eval mock. Nothing is evaluated: print(md5(N)) is emulated.

THINKPHP_MODE:
  vuln     path segments of ?s= or index.php/... holding ${@print(md5(N))} print md5(N) before the error page
  patched  the same requests get the plain error page
  reflect  other product echoing the request URL
"""
import os
import re
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("THINKPHP_MODE", "patched")
PAYLOAD = re.compile(r"^/index\.php(\?s=|/)a/b/c/\$\{@print\(md5\((\d+)\)\)\}$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        m = PAYLOAD.match(self.path)
        page = "<html><head><title>System Error</title></head><body>Module not found</body></html>"
        if MODE == "vuln" and m:
            return self._send(200, hashlib.md5(m.group(2).encode()).hexdigest() + page)
        if MODE == "reflect":
            return self._send(200, "<html><body>Unknown page " + self.path + "</body></html>")
        self._send(200, page)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
