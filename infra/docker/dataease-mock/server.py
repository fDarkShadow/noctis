#!/usr/bin/env python3
"""DataEase API (CVE-2024-56511). Modes: vuln (context path /demo), vuln_root, patched, catchall."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

MODE = os.environ.get("DATAEASE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        types = '{"code":0,"msg":null,"data":["folder","API","Excel","mysql","impala"]}'
        if MODE == "catchall":
            self._send(200, types, "application/json")
            return
        context = "" if MODE == "vuln_root" else "/demo"
        version = "2.10.4" if MODE == "patched" else "2.10.3"
        if self.path.startswith("/geo/.."):
            if MODE == "patched":
                self._send(401, '{"code":60004,"msg":"invalid uri","data":null}', "application/json")
            elif MODE == "vuln" and self.path == "/geo/../demo/de2api/datasource/types":
                self._send(200, types, "application/json")
            else:
                self._send(404, '{"status":404}', "application/json")
        elif self.path.startswith(context + "/de2api/"):
            self._send(500, '{"status":500,"error":"Internal Server Error"}', "application/json",
                       [("X-DE-EXECUTE-VERSION", version)])
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
