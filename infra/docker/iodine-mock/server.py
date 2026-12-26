#!/usr/bin/env python3
"""iodine static file service (CVE-2024-22050), with the reply headers observed on iodine 0.7.33 / 0.7.34.

IODINE_MODE: vuln (check before decoding) | patched (check after decoding) | windows (vuln, win.ini only) |
blanket (every path returns passwd with static headers) | nostatic (passwd content without the static headers).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("IODINE_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "mock"

    def _send(self, code, body, static=False):
        body = body.encode()
        self.send_response(code)
        if static:
            self.send_header("cache-control", "max-age=3600")
            self.send_header("etag", "M13fK9twles=")
        self.send_header("content-type", "application/octet-stream")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path.split("?")[0]
        if MODE == "blanket":
            return self._send(200, PASSWD, True)
        decoded = unquote(raw)
        checked = decoded if MODE == "patched" else raw
        if "/../" in checked or "//" in checked or ".." not in decoded:
            return self._send(404, "Not Found!")
        if MODE in ("vuln", "nostatic") and decoded.endswith("/etc/passwd"):
            return self._send(200, PASSWD, MODE == "vuln")
        if MODE == "windows" and decoded.endswith("/windows/win.ini"):
            return self._send(200, WININI, True)
        self._send(404, "Not Found!")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
