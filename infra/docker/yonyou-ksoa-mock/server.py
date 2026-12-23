#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("KSOA_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    files = {}

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        url = urlparse(self.path)
        if url.path != "/servlet/com.sksoft.bill.ImageUpload":
            return self._send(404, "Not Found")
        if VULN:
            Handler.files[parse_qs(url.query).get("filename", [""])[0]] = data
        self._send(200, "")

    def do_GET(self):
        name = self.path[len("/pictures/"):] if self.path.startswith("/pictures/") else ""
        if name not in Handler.files:
            return self._send(404, "Not Found")
        code = Handler.files[name]
        # "noexec": the file is stored and served as text.
        if VARIANT == "noexec":
            return self._send(200, code, "text/plain")
        m = re.search(r'"noctis"\+\((\d+)\*(\d+)\)', code)
        if ".delete()" in code:
            del Handler.files[name]
        self._send(200, "\r\nnoctis%d" % (int(m[1]) * int(m[2])) if m else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
