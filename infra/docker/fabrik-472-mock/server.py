#!/usr/bin/env python3
"""Fabrik (com_fabrik) manifest mock for the checks of releases before 4.7.2.

FABRIK_MODE: vuln (4.7.1), patched (4.7.2), other (a different component under the same path).
FABRIK_VERSION: announce this release instead (other fixed lines, e.g. 4.7.10).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FABRIK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != "/administrator/components/com_fabrik/fabrik.xml":
            return self._send(404, "Not found")
        name = "Other Component" if MODE == "other" else "com_fabrik"
        version = "4.7.2" if MODE == "patched" else "4.7.1"
        version = os.environ.get("FABRIK_VERSION") or version
        self._send(200, f'<?xml version="1.0"?>\n<extension type="component">\n'
                        f"\t<name>{name}</name>\n\t<version>{version}</version>\n</extension>\n",
                   "application/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
