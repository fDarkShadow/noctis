#!/usr/bin/env python3
"""HFS 3 Server header and loginSrp1 (CVE-2026-61500). Modes: vuln, patched, disabled (login API answers 405), other."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("HFS_MODE", "patched")
VERSION = os.environ.get("HFS_VERSION", "3.2.1" if MODE == "patched" else "3.2.0")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response_only(code)
        self.send_header("Server", "nginx" if MODE == "other" else "HFS %s 2026-07-05T10:00:00.000Z" % VERSION)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(200, "<title>File server</title><body><a href='/?get=login'>Login</a>")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "other" or self.path != "/~/api/loginSrp1":
            return self._send(404, "Not found")
        if self.headers.get("x-hfs-anti-csrf") != "1":
            return self._send(418, "anti-csrf")
        if MODE == "disabled":
            return self._send(405, "")
        if MODE == "patched":
            return self._send(200, '{"salt":"2310","pubKey":"8039"}', "application/json")
        return self._send(401, "", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
