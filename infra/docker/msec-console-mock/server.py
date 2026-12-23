#!/usr/bin/env python3
"""Mock Tencent MSEC console /FileUpload (CVE-2026-89040). Never touches the file system.

vuln: the client's file name is appended to <root>/tmp/ and the open error is returned.
patched: names with a path are refused. other: an upload service that echoes the file name.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MSEC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        self._send(404, "Not Found")

    def do_POST(self):
        body = self._body()
        m = re.search(rb'filename="([^"]*)"', body)
        if self.path != "/FileUpload" or not m:
            return self._send(404, "Not Found")
        name = m.group(1).decode()
        if MODE == "vuln":
            msg = "/msec/console/fs/tmp/" + name + " (No such file or directory)"
        elif MODE == "patched":
            msg = "invalid file name"
        else:
            msg = name + " (No such file or directory)"
        self._send(200, '{"status":100, "message":"%s"}' % msg)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
