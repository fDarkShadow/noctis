#!/usr/bin/env python3
"""Joomla UP plugin mock (CVE-2026-97163): the plugin manifest.

UP_MODE: vuln (6.0.29), patched (6.1.0), other (answers 200 to everything).
UP_VERSION overrides the announced version.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("UP_MODE", "patched")
VERSION = os.environ.get("UP_VERSION") or ("6.0.29" if MODE == "vuln" else "6.1.0")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code, ct, body = 404, "text/html", "Not found"
        if MODE == "other":
            code, body = 200, "<html><title>Media Portal</title><body>Welcome</body></html>"
        elif self.path == "/plugins/content/up/up.xml":
            code, ct = 200, "application/xml"
            body = ('<?xml version="1.0" encoding="utf-8"?>\n<extension version="3.4" type="plugin" group="content" '
                    f'method="upgrade">\n<name>Content - UP</name>\n<author>LOMART</author>\n<version>{VERSION}</version>\n</extension>\n')
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
