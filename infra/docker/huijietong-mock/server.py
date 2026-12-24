#!/usr/bin/env python3
"""Huijietong cloud video platform mock (CVE-2024-13991). HJT_MODE=vuln|patched|catchall|other; HJT_METHOD=GET|POST."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("HJT_MODE", "patched")
METHOD = os.environ.get("HJT_METHOD", "GET")
VERSION = "Linux version 3.10.0-1160.el7.x86_64 (mockbuild@kbuilder) (gcc version 4.8.5) #1 SMP\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def download(self, params):
        if MODE == "catchall":
            return self._send(200, VERSION, "application/octet-stream")
        if MODE in ("vuln", "other") and self.command == METHOD and params.get("fullPath", [""])[0] == "/proc/version":
            return self._send(200, VERSION, "application/octet-stream")
        self._send(302 if MODE == "patched" else 404, "")

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/fileDownload":
            return self.download(parse_qs(url.query))
        script = "" if MODE == "other" else "<script>var roleUrl='/him/api/rest/v1.0/node/role';</script>"
        self._send(200, "<html><head>%s</head></html>" % script)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if urlsplit(self.path).path == "/fileDownload":
            return self.download(parse_qs(data))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
