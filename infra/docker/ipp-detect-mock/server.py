#!/usr/bin/env python3
"""Internet Printing Protocol (IPP) mock (no CVE).

POST / with Content-Type application/ipp (Get-Printer-Attributes)

IPP_MODE
  vuln     answers with a successful Get-Printer-Attributes reply carrying printer attributes
  patched  the service is not an IPP server (404)
  echo     200 application/ipp that echoes the request (operation 0x000b is not a status)
  partial  200 application/ipp, successful status, no printer attributes (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("IPP_MODE", "patched")


def attr(tag, name, val):
    return bytes([tag]) + len(name).to_bytes(2, "big") + name.encode() + len(val).to_bytes(2, "big") + val.encode()


GROUP = (b"\x01" + attr(0x47, "attributes-charset", "utf-8") + attr(0x48, "attributes-natural-language", "en"))
FULL = (b"\x01\x01\x00\x00\x00\x00\x00\x01" + GROUP + b"\x04"
        + attr(0x42, "printer-name", "noctis-printer") + attr(0x41, "printer-make-and-model", "Noctis Mock Printer") + b"\x03")
PARTIAL = b"\x01\x01\x00\x00\x00\x00\x00\x01" + GROUP + b"\x03"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/ipp"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        req = self.rfile.read(n)
        if MODE == "echo":
            return self._send(200, req)
        if MODE == "vuln":
            return self._send(200, FULL)
        if MODE == "partial":
            return self._send(200, PARTIAL)
        self._send(404, b"Not found", "text/plain")

    def do_GET(self):
        self._send(404, b"Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
