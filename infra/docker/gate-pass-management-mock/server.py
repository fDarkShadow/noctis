#!/usr/bin/env python3
"""Gate Pass Management System login-exec.php (CVE-2018-25424), under GATEPASS_DIR.

GATEPASS_MODE=vuln     the password reaches the query: an extractvalue() payload errors out
GATEPASS_MODE=patched  the password is bound: redirect to the login failure page
GATEPASS_MODE=echo     the request is echoed back in an error page (proves nothing)
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("GATEPASS_MODE", "patched")
DIR = os.environ.get("GATEPASS_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if self.path != DIR + "/login-exec.php":
            return self._send(404, "Not found")
        password = form.get("password", [""])[0]
        if MODE == "echo":
            return self._send(200, f"XPATH syntax error: {password} Query failed")
        m = re.search(r"' or extractvalue\(1,concat\(0x7e,md5\((\d+)\)\)\)#", password)
        if MODE == "vuln" and m:
            digest = hashlib.md5(m.group(1).encode()).hexdigest()
            return self._send(200, f"XPATH syntax error: '~{digest[:31]}'Query failed")
        return self._send(302, "", [("Location", "login-failed.php")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
