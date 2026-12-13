#!/usr/bin/env python3
"""TRENDnet camera mock — /anony/mjpg.cgi served without authentication.

TNCAM_MODE:
  vuln     / asks for Basic auth (realm netcam); /anony/mjpg.cgi streams multipart JPEG without credentials
  patched  every path asks for Basic auth
  echo     honeypot: / asks for auth but every /anony/ path streams
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TNCAM_MODE", "patched")
JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _auth(self):
        body = b"Unauthorized"
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="netcam"')
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _stream(self):
        body = b"--netcam\r\nContent-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n" % len(JPEG) + JPEG + b"\r\n"
        self.send_response(200)
        self.send_header("Content-Type", "multipart/x-mixed-replace;boundary=netcam")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/anony/"):
            if MODE == "echo" or (MODE == "vuln" and self.path == "/anony/mjpg.cgi"):
                return self._stream()
        self._auth()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
