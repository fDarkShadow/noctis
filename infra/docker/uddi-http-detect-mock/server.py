#!/usr/bin/env python3
"""UDDI registry detection mock (no CVE).

POST / with a find_business inquiry

UDDI_MODE
  vuln     UDDI v2 businessList reply
  patched  404
  partial  generic SOAP fault, no UDDI namespace (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("UDDI_MODE", "patched")
UDDI = ("<?xml version=\"1.0\"?><soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><businessList generic=\"2.0\" operator=\"Mock\" truncated=\"false\" xmlns=\"urn:uddi-org:api_v2\"><businessInfos><businessInfo businessKey=\"b1\"><name>e</name><serviceInfos><serviceInfo serviceKey=\"s1\" businessKey=\"b1\"><name>svc</name></serviceInfo></serviceInfos></businessInfo></businessInfos></businessList></soap:Body></soap:Envelope>")
SOAP = "<?xml version=\"1.0\"?><soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><soap:Fault><faultstring>unknown</faultstring></soap:Fault></soap:Body></soap:Envelope>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        req = self.rfile.read(n).decode("latin-1")
        if "find_business" not in req:
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, UDDI)
        if MODE == "partial":
            return self._send(200, SOAP)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
