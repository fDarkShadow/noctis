#!/usr/bin/env python3
# Mock for CVE-2000-0521 — Savant serves CGI executables unprocessed.
#
# SAVANT_MODE
#   vuln      : Server: Savant/3.1, <dir>/cgitest.exe returns the PE image.
#   patched   : Savant, cgitest.exe is executed (text output).
#   notsavant : another server returns the image (feed requires Savant).
#   notpe     : Savant answers 200 with a non-executable body.
# SAVANT_DIR
#   CGI directory, default "/cgi-bin" (exercises the feed's dir loop).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SAVANT_MODE", "patched")
DIR = os.environ.get("SAVANT_DIR", "/cgi-bin")
PE = (b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + b"\x00" * 44
      + b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21"
        b"This program cannot be run in DOS mode.\r\r\n$" + b"\x00" * 16)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Savant/3.1" if MODE != "notsavant" else "Apache/2.4"

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == DIR + "/cgitest.exe":
            if MODE in ("vuln", "notsavant"):
                self._send(200, PE, "application/octet-stream")
            elif MODE == "notpe":
                self._send(200, "<html><body>cgitest</body></html>")
            else:
                self._send(200, "<html><body>CGI test output</body></html>")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
