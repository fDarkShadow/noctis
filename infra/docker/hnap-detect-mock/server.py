#!/usr/bin/env python3
"""HNAP detection mock (no CVE).

POST /HNAP1/ with the GetDeviceSettings SOAPAction returns the device settings envelope.

HNAP_MODE
  vuln     /HNAP1/ answers the GetDeviceSettings call (needs the SOAPAction header)
  patched  /HNAP1/ is not served (404)
  echo     every POST path returns the envelope (control must suppress it)
  partial  200 SOAP envelope without the SOAPActions list (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("HNAP_MODE", "patched")
NS = "http://purenetworks.com/HNAP1"
ENVELOPE = (
    '<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
    '<soap:Body><GetDeviceSettingsResponse xmlns="' + NS + '/"><GetDeviceSettingsResult>OK</GetDeviceSettingsResult>'
    '<SOAPActions><string>' + NS + '/GetDeviceSettings</string></SOAPActions></GetDeviceSettingsResponse></soap:Body></soap:Envelope>'
)
PARTIAL = '<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/></soap:Envelope>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found", "text/html")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n:
            self.rfile.read(n)
        path = urlsplit(self.path).path
        action = self.headers.get("SOAPAction", "")
        if MODE == "echo":
            return self._send(200, ENVELOPE)
        if path == "/HNAP1/" and NS + "/GetDeviceSettings" in action:
            if MODE == "vuln":
                return self._send(200, ENVELOPE)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
