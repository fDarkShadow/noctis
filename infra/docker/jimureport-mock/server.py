#!/usr/bin/env python3
"""JimuReport report listing.

JIMU_MODE: vuln (2.3.4: token required everywhere but the template listing), patched (2.5.4: token required there too),
noauth (no token service: everything answers, not this flaw), catchall (every path answers the same success envelope).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("JIMU_MODE", "patched")
DENIED = '{"code":500,"message":"Token校验失败，无权限访问！","success":false,"timestamp":1}'
LISTING = ('{"success":true,"message":"","code":200,"result":{"pageNo":1,"pageSize":10,"total":0,"pages":0,'
           '"records":[]},"timestamp":1}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json;charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            self._send(200, LISTING)
        elif path == "/jmreport/query/report/folder":
            self._send(200, LISTING if MODE == "noauth" else DENIED)
        elif path == "/jmreport/query/report/folder/template":
            self._send(200, DENIED if MODE == "patched" else LISTING)
        else:
            self._send(404, '{"status":404}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
