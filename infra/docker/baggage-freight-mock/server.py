#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("BAGGAGE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("BAGGAGE_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/wp-content/plugins/baggage-freight/readme.txt":
            self._send(404, "Not found")
            return
        if VARIANT == "other":
            self._send(200, "=== Freight Calculator ===\nStable tag: 2.0.0\n")
            return
        version = "2.0.0" if VULN else "2.1.0"
        self._send(200, "=== Baggage Freight Shipping Australia ===\nContributors: Shipster\nStable tag: %s\n" % version)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
