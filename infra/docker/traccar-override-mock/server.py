#!/usr/bin/env python3
"""Traccar mock for CVE-2025-61666: override folder traversal on Windows."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("TRACCAR_MODE", "patched") == "vuln"
MODE = os.environ.get("MODE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ctype="application/json", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        win_ini = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
        if MODE == "other":
            self._send(200, win_ini, "text/plain")
        elif self.path == "/api/server":
            self._send(200, '{"id":1,"registration":false,"readonly":false,"deviceReadonly":false,"version":"6.8.1"}')
        elif MODE == "everywhere" and "\\" in self.path:
            self._send(200, win_ini, "text/plain")
        elif "\\" in self.path:
            if not VULN:
                self._send(400, "Error 400 Suspicious Path Character", "text/html")
            elif MODE != "linux" and self.path.endswith("\\windows\\win.ini"):
                self._send(200, win_ini, "text/plain")
            else:
                self._send(404, "Not found", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
