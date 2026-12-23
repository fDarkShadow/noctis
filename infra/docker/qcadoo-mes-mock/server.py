#!/usr/bin/env python3
"""qcadoo MES login page and static resource handler (CVE-2026-148632).

QCADOO_MODE:    vuln | patched (unsafe paths refused)
QCADOO_VARIANT: "" | catchall (every path returns the descriptor)"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("QCADOO_MODE", "patched") == "vuln"
VARIANT = os.environ.get("QCADOO_VARIANT", "")

DESCRIPTOR = ('<?xml version="1.0" encoding="UTF-8"?>\n<plugin plugin="qcadooView" group="framework" version="1.5" '
              'xmlns="http://schema.qcadoo.org/plugin"></plugin>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/login.html":
            self._send(200, '<title>QCADOO MES :: login</title><link href="/qcadooView/public/css/core/login.css">',
                       "text/html")
        elif VARIANT == "catchall" or (VULN and self.path == "/qcadooView/public/../../qcadoo-plugin.xml"):
            self._send(200, DESCRIPTOR, "application/xml")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
