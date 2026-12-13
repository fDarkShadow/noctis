#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# TRACD_SERVER is the Server header the mock announces
SERVER = os.environ.get("TRACD_SERVER", "tracd/0.12.1 Python/2.7")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def version_string(self):
        return SERVER

    def do_GET(self):
        body = b"<html><body>Available projects</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
