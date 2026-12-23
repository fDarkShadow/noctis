#!/usr/bin/env python3
"""Sunhillo SureLine radarUpdater.cgi mock (CVE-2026-112350).

SURELINE_MODE: vuln / patched (filename confined) / passwd_everywhere (any request returns passwd) / other (404).
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SURELINE_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "passwd_everywhere":
            return self._send(200, PASSWD)
        if MODE == "other" or url.path != "/cgi/radarUpdater.cgi":
            return self._send(404, "Not Found")
        name = parse_qs(url.query).get("filename", [""])[0]
        if MODE == "vuln" and posixpath.normpath("/var/radar/" + name) == "/etc/passwd":
            return self._send(200, PASSWD)
        self._send(200, "File not found\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
