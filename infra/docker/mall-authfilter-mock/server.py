#!/usr/bin/env python3
"""Mall shop AuthorizationFilter (CVE-2024-53496). No account data: only empty lists are answered.

MALL_MODE: vuln / patched (the filter ignores ';') / other (a site that answers every request with the same list).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MALL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        empty = '{"message":"ok","state":0,"data":[]}'
        js = "application/json;charset=UTF-8"
        if MODE == "other":
            return self._send(200, empty, js)
        path = self.path.split("?")[0]
        route = "/mall/admin/user/list.do"
        login = [("Location", "http://%s/mall/admin/toLogin.html" % self.headers.get("Host", "localhost"))]
        if path == route or (MODE == "patched" and path.split(";")[0] == route):
            return self._send(302, "", headers=login)
        if path == route + ";":
            return self._send(200, empty, js)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
