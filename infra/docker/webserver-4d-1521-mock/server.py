#!/usr/bin/env python3
"""Webserver 4D Server header mock (CVE-2002-1521).

WS4D1521_MODE:
  vuln     Server: Web_Server_4D/3.6
  unknown  Server: Web_Server_4D (no version)
  patched  Server: Web_Server_4D/6.0.1
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

SERVER = {"vuln": "Web_Server_4D/3.6", "unknown": "Web_Server_4D"}.get(
    os.environ.get("WS4D1521_MODE", "patched"), "Web_Server_4D/6.0.1")


class Handler(BaseHTTPRequestHandler):
    server_version = SERVER
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def do_GET(self):
        body = b"<html><body>Web Server 4D</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
