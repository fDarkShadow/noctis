#!/usr/bin/env python3
"""Jooan IP camera mock: /goform/SingleHandlebyCommand, after the public write-up of CVE-2026-111281.

JOOAN_MODE      vuln | patched
JOOAN_CATCHALL  "1": every command answers success
"""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("JOOAN_MODE", "patched") == "vuln"
CATCHALL = os.environ.get("JOOAN_CATCHALL") == "1"

class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        command = query.get("singleCMD", [""])[0]
        if url.path != "/goform/SingleHandlebyCommand":
            self._send(404, "Not Found")
        elif CATCHALL:
            self._send(200, "success")
        elif (VULN and command == "SetDiagMode"
              and query.get("userkey", [""])[0] == "0192023a7bbd73250516f069df18b500"):
            self._send(200, "success")
        else:
            self._send(200, "fail")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
