#!/usr/bin/env python3
"""ServiceNow /stats.do mock (CVE-2026-13016). SN_BUILD: build tag shown; SN_MODE=other: no statistics page."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code, body = 404, "Not found"
        if os.environ.get("SN_MODE") == "other":
            code, body = 200, "<html><body>Welcome</body></html>"
        elif self.path == "/stats.do":
            code, body = 200, f"<html><body>Build name: x<br/>Build tag: {os.environ['SN_BUILD']}<br/></body></html>"
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
