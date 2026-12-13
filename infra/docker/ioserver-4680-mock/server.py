#!/usr/bin/env python3
"""IOServer ".../" directory traversal mock (CVE-2012-4680).

IOSERVER_MODE:
  vuln     "/.../" segments resolve to the drive root: an existing file is returned
  patched  traversal requests answer 404
  blanket  tarpit returning win.ini for every request (the absent-file control must suppress it)
IOSERVER_OS: windows (default, c:/windows/win.ini) | winnt (c:/winnt/win.ini) | bootini (c:/boot.ini)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("IOSERVER_MODE", "patched")
OS = os.environ.get("IOSERVER_OS", "windows")

WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\n[operating systems]\r\n"
FILES = {"windows": {"windows/win.ini": WIN_INI}, "winnt": {"winnt/win.ini": WIN_INI}, "bootini": {"boot.ini": BOOT_INI}}[OS]


class Handler(BaseHTTPRequestHandler):
    server_version = "IOServer/1.0.18.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path.split("?")[0])
        if MODE == "blanket":
            self._send(200, WIN_INI, "text/plain")
            return
        m = re.match(r"^(?:/\.\.\.)+/(.*)$", path)
        if MODE == "vuln" and m:
            content = FILES.get(m.group(1).lower())
            if content is not None:
                self._send(200, content, "text/plain")
                return
        if path == "/":
            self._send(200, "<html><body>IOServer</body></html>")
            return
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
