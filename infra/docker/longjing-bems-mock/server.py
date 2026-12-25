#!/usr/bin/env python3
"""Longjing BEMS API mock (CVE-2021-4463).

MOCK_MODE: vuln | patched | catchall (returns the passwd file for any name)."""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("MOCK_MODE") or os.environ.get("BEMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", head=False):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            self.wfile.write(body)

    PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"

    def do_GET(self):
        url = urlsplit(self.path)
        name = parse_qs(url.query).get("fileName", [""])[0]
        if url.path != "/api/downloads":
            self._send(404, "Not found")
        elif MODE == "catchall" or (MODE == "vuln" and name.endswith("../etc/passwd")):
            self._send(200, self.PASSWD, "application/octet-stream")
        elif MODE == "patched" and "../" in name:
            self._send(400, '{"code":400,"message":"invalid file name"}', "application/json")
        else:
            self._send(404, '{"code":404,"message":"file not found"}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
