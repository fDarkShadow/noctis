#!/usr/bin/env python3
"""Norman Security Suite (Njeeves.exe) detection mock (no CVE).

NORMANSEC_MODE
  vuln     every GET answers with "Server: Norman Security Suite"
  patched  generic server header
  echo     generic server header, but the body mentions Norman Security (header-only check must stay clean)
  partial  a Server header that merely contains the word later on (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NORMANSEC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        if MODE == "vuln":
            return "Norman Security Suite"
        if MODE == "partial":
            return "nginx (not Norman Security)"
        return "nginx"

    def do_GET(self):
        body = b"Norman Security Suite" if MODE == "echo" else b"It works"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
