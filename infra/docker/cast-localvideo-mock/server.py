#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# cast-localvideo. vuln = POST /getFile sends any file (CAST_MODE=vuln_win: a Windows host),
# patched = path refused, honeypot = every request returns a passwd file, other = unrelated server.

MODE = os.environ.get("CAST_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(404, "Not found")
        page = "<html><head><title>LocalCast</title></head><body>LocalCast</body></html>"
        self._send(200, page + (PASSWD if MODE == "honeypot" else ""))

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        path = parse_qs(raw).get("dir", [""])[0]
        if MODE == "honeypot":
            return self._send(200, PASSWD)
        if self.path == "/getFile":
            if MODE in ("vuln", "other") and path == "/etc/passwd":
                return self._send(200, PASSWD, "application/octet-stream")
            if MODE == "vuln_win" and path == "C:/Windows/win.ini":
                return self._send(200, "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n", "application/octet-stream")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
