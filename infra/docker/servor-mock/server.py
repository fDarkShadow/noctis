#!/usr/bin/env python3
"""Servor mock: encoded dot-segment traversal (CVE-2021-48011)."""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

# vuln: decodes after parsing (4.0.2). patched: normalises the decoded path. everywhere: every path returns the file.
MODE = os.environ.get("SERVOR_MODE", "patched")
NSSWITCH = "# /etc/nsswitch.conf\n\npasswd:         files\ngroup:          files\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("access-control-allow-origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path.split("?", 1)[0]
        path = unquote(raw)
        if MODE == "everywhere" and "%2e" in raw:
            return self._send(200, NSSWITCH)
        if MODE == "vuln" and "%2e%2e" in raw and path.endswith("/etc/nsswitch.conf"):
            return self._send(200, NSSWITCH)
        if posixpath.normpath(path) == "/":
            return self._send(200, "<html></html>")
        self._send(404, "404")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
