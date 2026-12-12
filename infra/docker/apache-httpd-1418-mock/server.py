#!/usr/bin/env python3
# Mock for the Apache HTTP Server inode-bearing ETag (CVE-2003-1418).
#
# ETAG_MODE
#   vuln    : Server: Apache/2.2.3, ETag "<inode>-<size>-<mtime>" (default
#             FileETag INode MTime Size of Apache before 2.3.14).
#   patched : Apache with the modern two-field ETag "<size>-<mtime>".
#   other   : not Apache (nginx banner) but a three-field ETag; must not be reported.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ETAG_MODE", "patched")
BODY = b"<html><body><h1>It works!</h1></body></html>"
PATHS = ("/", "/index.html")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.3"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return "nginx/1.18.0" if MODE == "other" else "Apache/2.2.3 (Unix)"

    def do_GET(self):
        if self.path.split("?")[0] not in PATHS:
            body = b"<html><body><h1>Not Found</h1></body></html>"
            self.send_response(404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        etag = '"2f1-4a5c9e12b4c80"' if MODE == "patched" else '"1d3b8c-2f1-4a5c9e12b4c80"'
        self.send_response(200)
        self.send_header("ETag", etag)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
