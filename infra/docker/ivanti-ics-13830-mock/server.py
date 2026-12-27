#!/usr/bin/env python3
"""Mock Ivanti Connect Secure / Policy Secure welcome page for CVE-2024-13830."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

VULN = os.environ.get("IVANTI_13830_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("IVANTI_13830_PRODUCT", "Ivanti Connect Secure")
VERSION = os.environ.get("IVANTI_13830_VERSION", "22.7R2.5" if VULN else "22.7R2.6")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/dana-na/auth/url_default/welcome.cgi"):
            return self._send(200, "<html><head><title>%s</title></head><body><script>var productVersion = "
                              "\"%s\";</script></body></html>" % (PRODUCT, VERSION))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
