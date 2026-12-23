#!/usr/bin/env python3
# http-server-spa file server (CVE-2021-48030).
# SPA_MODE: vuln | patched (stays in its root) | other (another server) | blanket (passwd-like file
# content for every path)
import os
import re
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SPA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "blanket":
            return self._send(200, "passwd: files\nhosts: files\nnameserver 10.0.0.1\n", "text/plain")
        if MODE == "other":
            return self._send(404, "Not Found")
        path = self.path.split("?")[0]
        if "." not in path.rsplit("/", 1)[-1]:
            return self._send(200 if path == "/" else 301, "<h1>app</h1>", "text/html")
        if MODE == "vuln" and re.fullmatch(r"(/\.\.)+/etc/nsswitch\.conf", path):
            return self._send(200, "# /etc/nsswitch.conf\npasswd: files\nhosts: files dns\n", "text/plain")
        self._send(404, "404 Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
