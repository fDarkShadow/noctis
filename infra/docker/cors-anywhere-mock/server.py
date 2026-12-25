#!/usr/bin/env python3
"""cors-anywhere (CVE-2020-36851): vuln = open proxy, patched = origin whitelist, catchall = 200 everywhere."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("CORS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        m = re.match(r"^/https?://([^/]+)", self.path)
        if MODE == "catchall":
            self._send(200, "Welcome " + self.path)
        elif not m:
            self._send(200, "This API enables cross-origin requests to anywhere.", "text/plain")
        elif not (self.headers.get("Origin") or self.headers.get("X-Requested-With")):
            self._send(400, "Missing required request header. Must specify one of: origin,x-requested-with", "text/plain")
        elif MODE != "vuln":
            self._send(403, 'The origin "%s" was not whitelisted by the operator of this proxy.' % self.headers.get("Origin"), "text/plain")
        else:
            self._send(404, "Not found because of proxy error: Error: getaddrinfo ENOTFOUND " + m.group(1), "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
