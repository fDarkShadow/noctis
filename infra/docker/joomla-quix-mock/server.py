#!/usr/bin/env python3
"""Quix manifest mock: vuln (Pro 6.2.0), patched (Pro 6.2.1), free (free 6.2.0), other."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/administrator/components/com_quix/quix.xml" and MODE != "other":
            version = "6.2.1" if MODE == "patched" else "6.2.0"
            tag = "free" if MODE == "free" else "pro"
            return self._send(200, '''<?xml version="1.0" encoding="utf-8"?>
<extension type="component" version="3.0" method="upgrade">
    <name>com_quix</name>
    <author>ThemeXpert</author>
    <version>%s</version>
    <tag>%s</tag>
</extension>
''' % (version, tag), "application/xml")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
