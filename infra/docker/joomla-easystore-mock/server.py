#!/usr/bin/env python3
# Joomla mock serving the EasyStore manifest (CVE-2026-65761).
# EASYSTORE_MODE: vuln / patched (web root), subdir (under /joomla), other (another extension).
# EASYSTORE_VERSION overrides the declared version.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EASYSTORE_MODE", "patched")
VERSION = os.environ.get("EASYSTORE_VERSION") or ("2.0.1" if MODE == "vuln" else "2.0.2")
NAME = "com_otherstore" if MODE == "other" else "com_easystore"
MANIFEST = f"""<?xml version="1.0" encoding="UTF-8"?>
<extension type="component" method="upgrade">
\t<name>{NAME}</name>
\t<author>JoomShaper</author>
\t<version>{VERSION}</version>
</extension>
"""
PATH = ("/joomla" if MODE == "subdir" else "") + "/administrator/components/com_easystore/easystore.xml"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        ok = self.path == PATH
        body = (MANIFEST if ok else "Not Found").encode()
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "application/xml" if ok else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
