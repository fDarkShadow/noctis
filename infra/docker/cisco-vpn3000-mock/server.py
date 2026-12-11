#!/usr/bin/env python3
# Mock for the Cisco VPN 3000 Concentrator web server (CVE-2002-1094, CSCdu35577).
# Vuln mode: any unknown .html page answers 200 with the software version page.
# Patched mode: unknown pages answer 404.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("VPN3000_MODE", "patched") == "vuln"

PAGE = (
    "<html><head><title>Cisco Systems, Inc. VPN 3000 Concentrator</title></head><body>"
    "<b>Software Version:</b> Cisco Systems, Inc./VPN 3000 Concentrator Version 3.5.Rel Jul 25 2001"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VULN_MODE and self.path.endswith(".html"):
            self._send(200, PAGE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
