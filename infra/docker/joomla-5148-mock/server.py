#!/usr/bin/env python3
"""Joomla! Simple File Upload module mock (CVE-2011-5148).

Serves <prefix>/index.php with the module's upload form and the module manifest
under <prefix>/modules/mod_simplefileuploadv1.3/. SFU_VERSION is the manifest
version (vuln 1.3, patched 1.3.5), SFU_FORM=0 drops the form from the page,
SFU_PREFIX the mount point (default "" = web root, "/joomla" for a subdirectory).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SFU_MODE", "patched") == "vuln"
VERSION = os.environ.get("SFU_VERSION") or ("1.3" if VULN_MODE else "1.3.5")
FORM = os.environ.get("SFU_FORM", "1") != "0"
PREFIX = os.environ.get("SFU_PREFIX", "").rstrip("/")
NAME = os.environ.get("SFU_NAME", "Simple File Upload")

PAGE = ('<html><body><form method="post" enctype="multipart/form-data">'
        '<input type="hidden" name="sfuFormFields44" value="" />'
        '<input type="file" name="uploadedfile44[]" /></form></body></html>')
NOFORM = "<html><body><h1>Home</h1></body></html>"
MANIFEST = ('<?xml version="1.0" encoding="utf-8"?><install type="module" version="1.5.0">'
            "<name>%s</name><version>%s</version></install>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == PREFIX + "/index.php":
            self._send(200, PAGE if FORM else NOFORM)
        elif path == PREFIX + "/modules/mod_simplefileuploadv1.3/mod_simplefileuploadv1.3.xml":
            self._send(200, MANIFEST % (NAME, VERSION), "text/xml")
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
