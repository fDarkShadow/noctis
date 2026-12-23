#!/usr/bin/env python3
"""Yonyou U8 CRM fillbacksettingedit.php mock (CVE-2024-58385); the HTML reply shape is assumed.
U8CRM_MODE: vuln | patched (login required) | echo (reflects the request)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("U8CRM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")

    def do_GET(self):
        m = re.search(r"CAST(?:%28|\()CAST(?:%28|\()(\d+)\+AS\+BIGINT(?:%29|\))\*(\d+)", self.path)
        if not self.path.startswith('/config/fillbacksettingedit.php?DontCheckLogin=1&') or not m:
            self._send(404, "Not Found")
        elif MODE == "vuln":
            self._send(200, '<html><input name="title" value="NC@N@Z"></html>'.replace("@N@", str(int(m.group(1)) * int(m.group(2)))), "text/html")
        elif MODE == "echo":
            self._send(200, "bad request " + self.path, "text/plain")
        else:
            self._send(403, "denied", extra=[])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
