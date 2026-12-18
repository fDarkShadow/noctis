#!/usr/bin/env python3
"""Public-Key-Pins (HPKP) header detection mock (no CVE).

HPKD_MODE:
  vuln     Public-Key-Pins: pin-sha256 x2; max-age=5184000; includeSubDomains
  patched  no Public-Key-Pins header
  zero     Public-Key-Pins: max-age=0 (HSTS disabled, must stay clean)
  nomax    Public-Key-Pins: pin-sha256 without max-age (must stay clean)
  nopin    Public-Key-Pins: max-age only, no pin-sha256 (must stay clean)
  report   Public-Key-Pins-Report-Only with pins (testing header, must stay clean)
  body     header name only in the body (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PINS = 'pin-sha256="47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="; pin-sha256="5C8kvU039KHvJxS1PMdMo6G2ICLmnRBV8PNZJ7gr1G0="'
MODE = os.environ.get("HPKD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html><body>Welcome</body></html>"
        if MODE == "body":
            body = b"<html><body>Public-Key-Pins: max-age=5184000</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if MODE == "vuln":
            self.send_header("Public-Key-Pins", PINS + '; max-age=5184000; includeSubDomains')
        elif MODE == "zero":
            self.send_header("Public-Key-Pins", "max-age=0")
        elif MODE == "nomax":
            self.send_header("Public-Key-Pins", PINS)
        elif MODE == "nopin":
            self.send_header("Public-Key-Pins", "max-age=5184000")
        elif MODE == "report":
            self.send_header("Public-Key-Pins-Report-Only", PINS + "; max-age=5184000")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
