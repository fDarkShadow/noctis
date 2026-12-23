#!/usr/bin/env python3
"""SonicWall GMS web interface mock: release shown in the /sgms/ page title (CVE-2026-66145).

SONICWALL_GMS_VERSION: release in the title; "none" is another product.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VERSION = os.environ.get("SONICWALL_GMS_VERSION", "9.6")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if VERSION == "none":
            code, title = 200, "Management Portal v8.7"
        elif urlsplit(self.path).path in ("/sgms/", "/sgms/login"):
            code, title = 200, f"SonicWall Universal Management Suite v{VERSION}"
        else:
            code, title = 404, "Not found"
        body = f"<html><head><title>{title}</title></head><body></body></html>".encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
