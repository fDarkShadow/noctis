#!/usr/bin/env python3
import os
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("VIGIL_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "catchall":
            if self.path != "/":
                return self._send(200, PASSWD, "text/plain")
        if VARIANT == "other":
            return self._send(200, "<html><title>Status</title><p>All systems report as healthy</p></html>")
        version = "1.29.1" if VULN else "1.29.2"
        if self.path == "/":
            return self._send(200, '<html><head><title>Status</title>'
                              '<link rel="stylesheet" href="/assets/stylesheets/common.css?v=%s" type="text/css" />'
                              '</head><body><p>This status page is powered by '
                              '<a href="https://github.com/valeriansaliou/vigil">Vigil</a>.</p></body></html>' % version)
        if VARIANT == "blocked" and "%2f" in self.path.lower():
            return self._send(400, "Bad request")
        if self.path.startswith("/assets/stylesheets/"):
            name = unquote(self.path[len("/assets/stylesheets/"):])
            if VULN and name.startswith("../") and name.lstrip("./") == "etc/passwd":
                return self._send(200, PASSWD, "application/octet-stream")
        self._send(404, "")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
