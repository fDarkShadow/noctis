#!/usr/bin/env python3
"""AspUpload sample page mock — Test11.asp left installed (CVE-2001-0938).

Environment:
  ASPUPLOAD_MODE      vuln | patched (default)
                        vuln:    <dir>/Test11.asp serves the sample upload form
                        patched: the sample scripts are removed (404)
  ASPUPLOAD_DIR       install path ("" = web root, or "/aspupload")
  ASPUPLOAD_WILDCARD  1 = every .asp path serves the same page (catch-all) — must not be reported
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("ASPUPLOAD_MODE", "patched")
DIR = os.environ.get("ASPUPLOAD_DIR", "").rstrip("/")
WILD = os.environ.get("ASPUPLOAD_WILDCARD", "") == "1"
PAGE = (b"<html><body><h2>AspUpload Test 11</h2>"
        b"<form method=\"POST\" enctype=\"multipart/form-data\" action=\"UploadScript11.asp\">"
        b"<input type=\"file\" name=\"FILE1\"><input type=\"submit\"></form></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if WILD and path.lower().endswith(".asp"):
            self._send(200, PAGE)
        elif MODE == "vuln" and path == DIR + "/Test11.asp":
            self._send(200, PAGE)
        else:
            self._send(404, b"<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
