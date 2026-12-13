#!/usr/bin/env python3
"""ASP.NET application trace mock (/trace.axd).

TRACE_MODE: vuln (trace.axd shows the Application Trace page) |
patched (trace.axd answers 404 as when tracing is local-only) |
blanket (honeypot: every path returns the trace page)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("TRACE_MODE", "patched")
PAGE = ("<html><head><title>Application Trace</title></head><body><h1>Application Trace</h1>"
        "<p>Requests to this Application: 3</p></body></html>")


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/7.5"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path.lower()
        if MODE == "blanket" or (MODE == "vuln" and path == "/trace.axd"):
            self._send(200, PAGE)
        else:
            self._send(404, "<html><body><h1>404 - File or directory not found.</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
