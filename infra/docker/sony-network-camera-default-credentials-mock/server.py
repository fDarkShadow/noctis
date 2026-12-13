#!/usr/bin/env python3
"""Sony network camera inquiry.cgi default-credentials mock (no CVE).

SONYCAM_MODE:
  vuln     Basic admin:admin gets the network settings, other credentials get 401
  patched  every request gets 401
  echo     honeypot: every request gets the network settings
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SONYCAM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != "/command/inquiry.cgi":
            return self._send(404, "Not Found")
        auth = self.headers.get("Authorization", "")
        good = auth == "Basic " + base64.b64encode(b"admin:admin").decode()
        if MODE == "echo" or (MODE == "vuln" and good):
            return self._send(200, "Dhcp=off\r\nIp=192.168.0.10\r\nSubnetmask=255.255.255.0\r\nGateway=192.168.0.1\r\n")
        self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="Sony camera"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
