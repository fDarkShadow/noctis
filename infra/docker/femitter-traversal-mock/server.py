#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# FEMITTER_MODE: vuln (both encoded traversals read the file), patched (404), echo (every request returns win.ini)
MODE = os.environ.get("FEMITTER_MODE", "patched")
PRE = "/%5C%5C..%2f..%2f..%2f..%2f"
PRE2 = "/..%2f..%2f..%2f..%2f"  # BaseHTTPRequestHandler collapses a leading run of slashes
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n"
BOOTINI = "[boot loader]\ntimeout=30\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if MODE == "echo":
            return self._send(200, WININI)
        if MODE == "vuln" and p.startswith(PRE):
            tail = p[len(PRE):]
            if tail.startswith(("windows/win.ini%%20", "winnt/win.ini%%20")):
                return self._send(200, WININI)
            if tail.startswith("boot.ini%%20"):
                return self._send(200, BOOTINI)
            return self._send(404, "Not found")
        if MODE == "vuln" and p.startswith(PRE2):
            tail = p[len(PRE2):]
            if tail in ("windows/win.ini", "winnt/win.ini"):
                return self._send(200, WININI)
            if tail == "boot.ini":
                return self._send(200, BOOTINI)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
