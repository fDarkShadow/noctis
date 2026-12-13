#!/usr/bin/env python3
"""wodWebServer.NET directory traversal mock (no CVE).

GET /..%5C/..%5C/..%5C/<file>   (%5C decoded to a backslash after the path check)

WODWEB_MODE
  vuln     boot.ini and windows\\win.ini are served; any other file gives 404
  patched  traversal sequences are refused (400)
  blanket  honeypot: every path serves both files (random-file control suppresses it)
  other    vulnerable behaviour but a different Server header (gate)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("WODWEB_MODE", "patched")
BOOT = "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
WIN = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Apache" if MODE == "other" else "wodWebServer.NET/1.3.3"

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path
        if raw == "/":
            return self._send(200, "<html>wod</html>", "text/html")
        path = unquote(raw).replace("/", "\\").lower()
        if MODE == "blanket":
            return self._send(200, BOOT + WIN)
        if MODE in ("vuln", "other") and "..\\" in path:
            if path.endswith("boot.ini"):
                return self._send(200, BOOT)
            if path.endswith("win.ini"):
                return self._send(200, WIN)
        self._send(404 if MODE != "patched" else 400, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
