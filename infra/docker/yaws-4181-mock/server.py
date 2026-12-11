#!/usr/bin/env python3
"""Mock of Yaws <= 1.89 (CVE-2010-4181).

Vuln mode: a path using ".\\..\\" sequences escapes the docroot and serves the Windows
boot.ini / win.ini files. Patched mode: the same requests answer 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("YAWS_MODE", "patched") == "vuln"
FILES = {
    "boot.ini": "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n",
    "windows\\win.ini": "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "Yaws/1.89" if VULN_MODE else "Yaws/1.90"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline.split(" ")[1].split("?")[0]
        if raw == "/":
            self._send(200, "<html><title>Yaws</title></html>")
            return
        prefix = "/.\\..\\.\\..\\.\\..\\"
        if VULN_MODE and raw.startswith(prefix) and raw[len(prefix):] in FILES:
            self._send(200, FILES[raw[len(prefix):]], "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
