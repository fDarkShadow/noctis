#!/usr/bin/env python3
# Mock for MiniWeb HTTP Server <= build 300 unauthenticated file upload (CVE-2013-10047).
#
#   vuln     : a multipart/form-data POST (to any path) stores the "file" part under
#              its filename in the web root, answers 200, and a later GET returns it.
#   patched  : the upload handler is gone — POST answers 404 and nothing is stored.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("MINIWEB_MODE", "patched") == "vuln"
STORE = {}

FILE_PART = re.compile(
    rb'Content-Disposition: form-data; name="file"; filename="([^"]+)"\r\n'
    rb'Content-Type: [^\r\n]*\r\n\r\n(.*?)\r\n--', re.S)


class Handler(BaseHTTPRequestHandler):
    server_version = "MiniWeb"
    sys_version = ""

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in STORE:
            self._send(200, STORE[self.path])
        elif self.path in ("/", "/index.html"):
            self._send(200, "<html><body>MiniWeb</body></html>", "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n)
        m = FILE_PART.search(body)
        if VULN_MODE and m:
            STORE["/" + m.group(1).decode(errors="replace")] = m.group(2)
            self._send(200, "<html><body>Upload OK</body></html>", "text/html")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
