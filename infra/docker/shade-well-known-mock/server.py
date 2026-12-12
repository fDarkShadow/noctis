#!/usr/bin/env python3
"""Web server whose /.well-known/ folders hold Shade/Troldesh ransomware delivery files (mock).

SHADE_MODE:
  vuln     404 for unknown names (like a web server), but msg.jpg (a Windows executable named .jpg) and pik.zip
           (a zip archive) exist under /.well-known/acme-challenge/
  patched  nothing planted: 404 everywhere
  soft200  catch-all server: answers 200 with an HTML page (and the DOS-mode text) for every URL
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SHADE_MODE", "patched")
DIR = "/.well-known/acme-challenge/"
FILES = {
    DIR + "msg.jpg": b"MZ\x90\x00\x03\x00\x00\x00\x04\x00 !This program cannot be run in DOS mode.\r\r\n$\x00",
    DIR + "pik.zip": b"PK\x03\x04\x14\x00\x00\x00\x08\x00noctis",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/octet-stream"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "soft200":
            return self._send(200, b"<html><body>Welcome. This program cannot be run in DOS mode</body></html>", "text/html")
        if MODE == "vuln" and path in FILES:
            return self._send(200, FILES[path])
        return self._send(404, b"<html><body>Not Found</body></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
