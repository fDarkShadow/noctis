#!/usr/bin/env python3
"""Supermicro IPMI/BMC mock. SMIPMI_MODE: vuln (/PSBlock, /PSStore, /PMConfig.dat, /wsman/simple_auth.passwd serve the
ADMIN password), patched (the files answer 404), echo (every path answers the file -> the random-path control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("SMIPMI_MODE", "patched")
DESC = b"<?xml version=\"1.0\"?><root><device><manufacturer>Supermicro</manufacturer><modelURL>http://www.supermicro.com</modelURL></device></root>"
# header bytes, "ADMIN", 11 filler bytes, then the password string
BLOB = b"\x00\x01\x02\x03\x04\x05\x06\x07ADMIN" + b"\x00" * 11 + b"S3cretPassw0rd\x00\x00\x00"
FILES = {"/PSBlock", "/PSStore", "/PMConfig.dat", "/wsman/simple_auth.passwd"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if p == "/IPMIdevicedesc.xml":
            return self._send(200, DESC, "text/xml")
        if MODE == "echo" or (MODE == "vuln" and p == "/PSBlock"):
            return self._send(200, BLOB, "application/octet-stream")
        self._send(404, b"Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
