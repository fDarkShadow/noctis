#!/usr/bin/env python3
"""Grav behind IIS mock (CVE-2026-100669): vendor deny rule on a case-insensitive file system.

GRAVWC_MODE: vuln (rule is case sensitive), patched (2.0.25, ignoreCase), other (answers the
package list to every path).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GRAVWC_MODE", "patched")
LIST = '{"packages":[{"name":"rockettheme/toolbox","version":"1.7.0"}],"dev":false}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            return self._send(200, LIST)
        flags = re.IGNORECASE if MODE == "patched" else 0
        if re.match(r"^/*vendor/(.*)\.json[. ]*$", path, flags):
            return self._send(301, "", "text/html", [("Location", "/error")])
        if path.lower() == "/vendor/composer/installed.json":
            return self._send(200, LIST)
        self._send(404, "Not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
