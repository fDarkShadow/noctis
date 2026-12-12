#!/usr/bin/env python3
"""FreePBX music module upload file name injection mock (no CVE).

FPBX_MODE:
  vuln     <dir>/admin/ajax.php?module=music&command=upload evaluates $(echo ...$((a+b))...) in the uploaded file name and
           quotes the expanded name in an HTTP 500 error.
  patched  the upload is rejected with a JSON error (HTTP 200), the name is never evaluated or quoted.
  reflect  HTTP 500 error quoting the raw, unevaluated name.
FPBX_DIR: install folder, default "" (web root).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FPBX_MODE", "patched")
DIR = os.environ.get("FPBX_DIR", "").rstrip("/")


def expand(name):
    def arith(m):
        return str(int(m.group(1)) + int(m.group(2)))
    inner = lambda m: re.sub(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)", arith, m.group(1))
    return re.sub(r"\$\(echo (.*?)\)(?=\.wav)", inner, name)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        parts = urlsplit(self.path)
        n = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(n).decode("utf-8", "replace")
        if parts.path != DIR + "/admin/ajax.php" or "module=music" not in parts.query:
            self._send(404, "Not Found")
            return
        m = re.search(r'name="files\[1\]"; filename="([^"]*)"', data)
        name = m.group(1) if m else ""
        if MODE == "vuln":
            self._send(500, "<b>Error</b> sox FAIL formats: can't open input file `%s': No such file" % expand(name))
        elif MODE == "reflect":
            self._send(500, "<b>Error</b> sox FAIL formats: can't open input file `%s': No such file" % name)
        else:
            self._send(200, '{"status":false,"message":"Unsupported file"}', "application/json")

    def do_GET(self):
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
