#!/usr/bin/env python3
"""ai-goofish-monitor mock (CVE-2026-10044). GOOFISH_MODE: vuln (Windows), patched, linux (vulnerable code on Linux)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GOOFISH_MODE", "patched")
WIN_INI = '{"filename":"C:\\\\Windows\\\\win.ini","content":"; for 16-bit app support\\n[fonts]\\n[extensions]\\n"}'


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/api/prompts/C:%5CWindows%5Cwin.ini":
            if MODE == "vuln":
                self._send(200, WIN_INI)
            elif MODE == "linux":
                self._send(404, '{"detail":"Prompt \u6587\u4ef6\u672a\u627e\u5230"}')
            else:
                self._send(400, '{"detail":"invalid filename"}')
        else:
            self._send(404, '{"detail":"Not Found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
