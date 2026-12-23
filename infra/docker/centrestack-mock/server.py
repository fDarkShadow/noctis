#!/usr/bin/env python3
import os, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CENTRESTACK_MODE", "patched") == "vuln"
BUILD = os.environ.get("CENTRESTACK_BUILD", "16.9.10400.56700" if VULN_MODE else "17.5.10600.57100")
PRODUCT = os.environ.get("CENTRESTACK_PRODUCT", "CentreStack")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra_headers=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/portal/loginpage.aspx":
            self._send(200, f"<html><head><title>\r\n\t{PRODUCT} - Login\r\n</title></head><body>Gladinet {PRODUCT} Login"
                            f"<div>&copy;2008-2026 GLADINET, INC. ALL RIGHTS RESERVED.\r\n<br />(Build {BUILD})</div></body></html>")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        if self.path == "/portal/loginpage.aspx":
            if VULN_MODE:
                self._send(302, "", extra_headers={"Location": "/portal/"})
            else:
                self._send(500, "The state information is invalid for this page and might be corrupted.")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
