#!/usr/bin/env python3
"""Tiny HTTP Server (Server: TinyServer) mock with a Windows path traversal.

TINY_MODE: vuln (../ in the path reaches /windows/win.ini and /boot.ini) |
patched (traversal requests answer 404) | blanket (honeypot: every path returns win.ini) |
other (a different server banner)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TINY_MODE", "patched")
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "TinyServer"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def version_string(self):
        return "nginx" if MODE == "other" else "TinyServer"

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.lower()
        if MODE == "blanket":
            self._send(200, WIN_INI + BOOT_INI, "text/plain")
        elif p == "/":
            self._send(200, "<html><body>Tiny HTTP Server</body></html>")
        elif MODE == "vuln" and p.startswith("/../"):
            if p.endswith("/windows/win.ini"):
                self._send(200, WIN_INI, "text/plain")
            elif p.endswith("/boot.ini"):
                self._send(200, BOOT_INI, "text/plain")
            else:
                self._send(404, "Not Found")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
