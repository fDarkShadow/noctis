#!/usr/bin/env python3
"""VMware vCenter Server detection mock (no CVE).

POST /sdk  (vSphere SOAP RetrieveServiceContent)

VCENTER_DETECT_MODE
  vuln     /sdk answers a service content with fullName "VMware vCenter Server 7.0.3 build-12345"
  esxi     /sdk answers a service content with fullName "VMware ESXi 7.0.3" (not vCenter, FP guard)
  patched  404
  echo     every POST path answers the vCenter service content (control must suppress it)
  partial  /sdk answers 200 without the service content
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("VCENTER_DETECT_MODE", "patched")
SOAP = ('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
        '<soapenv:Body><RetrieveServiceContentResponse xmlns="urn:vim25"><returnval><about><name>%s</name>'
        '<fullName>%s</fullName><version>7.0.3</version></about></returnval></RetrieveServiceContentResponse>'
        '</soapenv:Body></soapenv:Envelope>')
VCENTER = SOAP % ("VMware vCenter Server", "VMware vCenter Server 7.0.3 build-12345")
ESXI = SOAP % ("VMware ESXi", "VMware ESXi 7.0.3 build-1")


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
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n).decode(errors="replace") if n else ""
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, VCENTER)
        if path == "/sdk" and "RetrieveServiceContent" in data:
            if MODE == "vuln":
                return self._send(200, VCENTER)
            if MODE == "esxi":
                return self._send(200, ESXI)
            if MODE == "partial":
                return self._send(200, "<html>ok</html>", "text/html")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
