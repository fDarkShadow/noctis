#!/usr/bin/env python3
"""RomPager /rom-0 mock.

ROM0_MODE:
  vuln       Server: RomPager/4.07; /rom-0 answers 200 with a backup blob holding dbgarea and spt.dat
  patched    Server: RomPager/4.07; /rom-0 answers 404
  reflector  honeypot: every path answers 200 with the backup blob (control must suppress the finding)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ROM0_MODE", "patched")
BLOB = b"\x00\x01RomPager backup\x00dbgarea\x00\x02\x03spt.dat\x00\xff\xfe"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "RomPager/4.07 UPnP/1.0"

    def do_GET(self):
        if MODE == "reflector" or (MODE == "vuln" and self.path == "/rom-0"):
            body, code, ct = BLOB, 200, "application/octet-stream"
        else:
            body, code, ct = b"<html><body>Not Found</body></html>", 404, "text/html"
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
