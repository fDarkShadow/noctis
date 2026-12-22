#!/usr/bin/env python3
"""Wisp serve_static mock (CVE-2026-28807): strip ".." then percent-decode."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("WISP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        passwd = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        # "catchall" answers every request with the file, "traversal" decodes without stripping (another server): neither is this flaw.
        if MODE == "catchall":
            return self._send(200, passwd, "application/octet-stream")
        raw = self.path.split("?", 1)[0]
        if raw.startswith("/static/"):
            rest = raw[len("/static/"):]
            decoded = unquote(rest)
            if MODE == "vuln":
                path = unquote(rest.replace("..", ""))
            elif MODE == "traversal":
                path = decoded
            else:
                path = decoded.replace("..", "")
            if path.startswith("../") and path.endswith("etc/passwd"):
                return self._send(200, passwd, "application/octet-stream")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
