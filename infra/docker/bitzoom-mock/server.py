#!/usr/bin/env python3
"""BitZoom password recovery.

BITZOOM_MODE is vuln / patched / other (a site printing back whatever it is posted).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("BITZOOM_MODE", "patched")
PREFIX = os.environ.get("BITZOOM_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if PREFIX:
            if not self.path.startswith(PREFIX + "/"):
                return self._send(404, "Not Found")
            self.path = self.path[len(PREFIX):]
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "other":
            return self._send(200, unquote(raw))
        if self.path != "/forgot.php":
            return self._send(404, "Not Found")
        rollno = parse_qs(raw).get("rollno", [""])[0]
        hit = re.search(r"' UNION SELECT 1,2,3,4,5,CONCAT\(0x4e4f43544953,(\d+)\*(\d+)\),7,8,9,10,11,12,13,14,15-- ", rollno)
        if MODE == "vuln" and hit:
            product = int(hit.group(1)) * int(hit.group(2))
            return self._send(200, f'<b>Name : </b></font><font size="2px" color=blue><b>NOCTIS{product}</font>')
        return self._send(200, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
