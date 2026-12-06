#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("HPMPA_MODE", "patched") == "vuln"
VERSION = "2.6.2" if VULN_MODE else "2.6.4"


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
        if self.path.split("?")[0] in ("/hpmpa/home/", "/hpmpa/home"):
            self._send(200, "<html><head><title>HP Managed Printing Administration</title></head>"
                            "<body><dl><dt>Version</dt><dd>v%s</dd></dl></body></html>" % VERSION)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
