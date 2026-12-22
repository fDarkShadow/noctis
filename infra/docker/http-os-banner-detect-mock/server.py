#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OSBANNER_MODE", "patched")
# Server / X-Powered-By headers per mode.
HEADERS = {
    "vuln": ("Apache/2.4.52 (Ubuntu)", None),            # Ubuntu 22.04
    "iis": ("Microsoft-IIS/10.0", "ASP.NET"),            # Windows
    "php": ("Apache", "PHP/8.1.2-1ubuntu2.9"),           # Ubuntu 22.04 via PHP package
    "patched": ("Apache", None),                         # no OS marker
    "bigip": ("BigIP", None),                            # cross-platform product
    "empty": ("Apache/2.4.6 ()", None),                  # empty OS tag
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        server, xpb = HEADERS.get(MODE, HEADERS["patched"])
        body = b"<html><body>It works</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", server)
        if xpb:
            self.send_header("X-Powered-By", xpb)
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return ""

    def send_response(self, code, message=None):
        # keep BaseHTTPRequestHandler from adding its own Server/Date headers
        self.log_request(code)
        self.send_response_only(code, message)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
