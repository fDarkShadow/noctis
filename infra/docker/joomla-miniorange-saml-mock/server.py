#!/usr/bin/env python3
"""Joomla com_miniorange_saml manifest mock (CVE-2026-77998)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("MO_SAML_VERSION", "11.0.2")
NAME = os.environ.get("MO_SAML_NAME", "com_miniorange_saml")
MANIFEST = f"""<?xml version="1.0" encoding="utf-8"?>
<extension type="component" version="3.0" method="upgrade">
    <name>{NAME}</name>
    <creationDate>May 2017</creationDate>
    <author>miniOrange Security Software Pvt. Ltd.</author>
    <version>{VERSION}</version>
</extension>
"""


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
        if self.path == "/administrator/components/com_miniorange_saml/miniorange_saml.xml":
            self._send(200, MANIFEST, "application/xml")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
