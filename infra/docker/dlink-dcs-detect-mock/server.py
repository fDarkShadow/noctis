#!/usr/bin/env python3
"""D-Link DCS IP camera web interface detection mock (no CVE).

GET /  and  GET /common/info.cgi

DCSD_MODE
  vuln     Server: dcs-lig-httpd on /, model info on /common/info.cgi
  realm    401 Digest challenge with realm "DCS-930L" (no Server header)
  patched  the page is not served (404)
  echo     every path returns 200 with a DCS realm header (a 200 is not a challenge)
  partial  Server: nginx, 401 with another realm (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DCSD_MODE", "patched")
INFO = "model=DCS-932L\nversion=1.13.04\nhw_version=B1\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, server=None, auth=None):
        body = body.encode()
        self.send_response(code, "OK" if code == 200 else None)
        self.send_header("Content-Type", "text/html")
        if server:
            self.send_header("Server", server)
        if auth:
            self.send_header("WWW-Authenticate", auth)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, "<html></html>", auth='Digest realm="DCS-930L", nonce="x"')
        if MODE == "vuln":
            if path == "/":
                return self._send(200, "<html><body>camera</body></html>", server="dcs-lig-httpd")
            if path == "/common/info.cgi":
                return self._send(200, INFO, server="dcs-lig-httpd")
        if MODE == "realm" and path == "/":
            return self._send(401, "Unauthorized", auth='Digest realm="DCS-930L", nonce="abc"')
        if MODE == "partial" and path == "/":
            return self._send(401, "Unauthorized", server="nginx", auth='Basic realm="router"')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
