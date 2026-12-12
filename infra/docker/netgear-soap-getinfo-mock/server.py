#!/usr/bin/env python3
"""NETGEAR router SOAP GetInfo password disclosure mock (no CVE).

NGSOAP_MODE:
  vuln     POST / with SOAPAction ...LANConfigSecurity:1#GetInfo answers a GetInfoResponse with NewPassword
  patched  the SOAP service answers 401 without a login
  echo     honeypot: every POST answers the same GetInfoResponse whatever the action
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NGSOAP_MODE", "patched")
ACTION = "urn:NETGEAR-ROUTER:service:LANConfigSecurity:1#GetInfo"
BODY = ('<?xml version="1.0"?><SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">'
        '<SOAP-ENV:Body><m:GetInfoResponse xmlns:m="urn:NETGEAR-ROUTER:service:LANConfigSecurity:1">'
        '<NewPassword>S3cretRouterPw</NewPassword></m:GetInfoResponse></SOAP-ENV:Body></SOAP-ENV:Envelope>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, "<html><body>router</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        action = self.headers.get("SOAPAction", "").strip('"')
        if MODE == "echo" or (MODE == "vuln" and action == ACTION):
            self._send(200, BODY, "text/xml")
        elif MODE == "patched" and action == ACTION:
            self._send(401, "Unauthorized")
        else:
            self._send(200, "<html><body>router</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
