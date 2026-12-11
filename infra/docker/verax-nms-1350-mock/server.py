#!/usr/bin/env python3
"""Mock for CVE-2013-1350 (Verax NMS unauthenticated AMF getAllUsers).

Both modes serve index.jsp with a cookie scoped to /enetworkmanagementsystem-fds.
  vuln    - POST .../messagebroker/amf with the getAllUsers AMF packet returns an AMF body listing the
            user table columns (user_id, user_pass, user_phone, ...).
  patched - the same call is rejected with an AMF-style fault that carries no table.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("VERAX_MODE", "patched") == "vuln"
AMF_PATH = "/enetworkmanagementsystem-fds/messagebroker/amf"
INDEX_PATH = "/enetworkmanagementsystem-fds/eNetworkManagementSystem/index.jsp"
CALL = b"userService.getAllUsers"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == INDEX_PATH:
            self._send(200, "<html><title>Verax NMS</title></html>\n",
                       extra={"Set-Cookie": "JSESSIONID=ABC123; Path=/enetworkmanagementsystem-fds"})
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        data = self.rfile.read(n)
        if self.path == AMF_PATH and CALL in data and "x-amf" in self.headers.get("Content-Type", ""):
            if VULN_MODE:
                body = (b"\x00\x00\x00\x00\x00\x01\x00\x0b/1/onResult\x00\x04null\x00\x00\x00\x00\x0a"
                        b"\x00\x00\x00\x01\x03\x00\x07user_id\x00\x3f\xf0\x00\x00\x00\x00\x00\x00"
                        b"\x00\x09user_name\x02\x00\x05admin\x00\x09user_pass\x02\x00\x0cMOCKHASH0000"
                        b"\x00\x0auser_phone\x02\x00\x0b00000000000\x00\x00\x09"
                        b"edu.enetworkmanagementsystem.User")
                self._send(200, body, ct="application/x-amf")
            else:
                self._send(200, b"\x00\x00\x00\x00\x00\x01\x00\x0b/1/onStatus\x00\x04null\xff\xff\xff\xff"
                           b"\x02\x00\x0eAccess denied\x00", ct="application/x-amf")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
