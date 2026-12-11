#!/usr/bin/env python3
# Mock for CVE-2004-1977 — 3Com NBX NetSet web interface.
# NBX_MODE: vuln (home page carries sysObjectID + the NBX OID, other paths 404),
# patched (generic page), honeypot (the NBX page for every path).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NBX_MODE", "patched")
NBX = (b"<html><head><title>NBX NetSet</title></head><body><h1>NBX NetSet</h1>"
       b"<table><tr><td>sysObjectID</td><td>1.3.6.1.4.1.43.1.17</td></tr></table></body></html>")


class Handler(BaseHTTPRequestHandler):
    server_version = "VxWorks/5.4"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "honeypot" or (MODE == "vuln" and self.path == "/"):
            self._send(200, NBX)
        elif self.path == "/":
            self._send(200, b"<html><body>It works</body></html>")
        else:
            self._send(404, b"Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
