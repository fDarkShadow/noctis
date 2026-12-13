#!/usr/bin/env python3
# Mock for CVE-2010-3743 — Visual Synapse HTTP Server backslash traversal.
#
# VSHTTP_MODE
#   vuln    : /..\..\..\windows\win.ini (and winnt/boot.ini) returns the file.
#   patched : traversal answers 404.
#   blanket : every path except "/" returns win.ini content — the control must suppress it.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VSHTTP_MODE", "patched")
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Visual Synapse HTTP Server"

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            return self._send(200, "<html><body>Visual Synapse HTTP Server</body></html>")
        if MODE == "blanket":
            return self._send(200, WIN_INI, "text/plain")
        if MODE == "vuln" and path.startswith("/..\\"):
            low = path.lower().replace("\\", "/")
            if low.endswith("/windows/win.ini") or low.endswith("/winnt/win.ini"):
                return self._send(200, WIN_INI, "text/plain")
            if low.endswith("/boot.ini"):
                return self._send(200, BOOT_INI, "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
