#!/usr/bin/env python3
# jotty·page mock. JOTTY_MODE=vuln serves the traversal, patched answers 404, blanket returns a passwd file for any path.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JOTTY_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nbin:x:1:1:bin:/bin:/sbin/nologin\n"
PREFIX = "/api/app-icons/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path
        if path == "/site.webmanifest":
            if MODE == "other":
                return self._send(404, "Not found")
            return self._send(200, '{"name": "jotty·page", "short_name": "jotty·page"}', "application/manifest+json")
        if MODE == "blanket":
            return self._send(200, PASSWD, "application/octet-stream")
        if MODE in ("vuln", "other") and path.startswith(PREFIX) and path.endswith("%2Fetc%2Fpasswd") and "..%2F" in path:
            return self._send(200, PASSWD, "application/octet-stream")
        return self._send(404, '{"error":"File not found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
