#!/usr/bin/env python3
import os
import re
from hashlib import md5
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("CW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    PAGE = '<!DOCTYPE html><html lang="en" ng-app="cassandra"><head><title>Cassandra Web</title></head></html>'
    PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"

    def do_GET(self):
        path = unquote(self.path)
        if MODE == "everywhere" and self.path != "/":
            return self._send(200, self.PASSWD, "text/plain")
        if MODE == "vuln" and path.startswith("/../") and path.endswith("/etc/passwd"):
            return self._send(200, self.PASSWD, "text/plain")
        self._send(200, self.PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
