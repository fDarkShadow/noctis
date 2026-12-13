#!/usr/bin/env python3
"""McAfee myCIO banner mock. MYCIO_MODE: vuln (Server: myCIO/1.0) | patched (Server: Apache)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MYCIO_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "myCIO/1.0" if VULN else "Apache/2.4"

    def do_GET(self):
        body = b"<html><body>Welcome</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
