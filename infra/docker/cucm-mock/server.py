#!/usr/bin/env python3
"""Mock Cisco Unified CM — CVE-2026-20230 WebDialer SSRF/RCE exposure.

CUCM_MODE:
  vuln     UDS version document + WebDialer SOAP service enabled (WSDL served
           at /webdialer/services/WebdialerSoapService70 and WebdialerSoapImpl)
  impl     as vuln, but only the WebdialerSoapImpl service path exists
  static   as vuln, but ?wsdl disabled: only the static /webdialer/wsdl/wd70.wsdl
  patched  UDS version document, WebDialer disabled (404) — the default
  echo     a non-CUCM server that answers 200 everywhere and quotes the raw
           request in the body (debug page / WAF page / honeypot) — true
           negative for the reflected-request false positive (#2362)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CUCM_MODE", "patched")
WEBDIALER_PATHS = {
    "vuln": ("/webdialer/services/WebdialerSoapService70", "/webdialer/services/WebdialerSoapImpl"),
    "impl": ("/webdialer/services/WebdialerSoapImpl",),
}.get(MODE, ())
STATIC_WSDL = MODE == "static"
CUCM_VERSION = "14.0.1.13900(155)" if MODE in ("vuln", "impl", "static") else "14.0.1.16900(20)"

# Shape of the documented UDS GET /cucm-uds/version reply.
UDS_VERSION = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<versionInformation uri="https://cucm.example.local:8443/cucm-uds/version" version="14.0.1">'
    f"<version>{CUCM_VERSION}</version>"
    "<capabilities><usersResourceAuthEnabled>false</usersResourceAuthEnabled></capabilities>"
    "</versionInformation>"
)

# Trimmed WebDialer SOAP WSDL (Axis-generated document, operations only).
WSDL = """<?xml version="1.0" encoding="UTF-8"?>
<wsdl:definitions targetNamespace="urn:WebdialerSoap" xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:impl="urn:WebdialerSoap">
 <wsdl:portType name="WDSoapInterface">
  <wsdl:operation name="makeCallSoap" parameterOrder="in0 in1 in2 in3"/>
  <wsdl:operation name="endCallSoap" parameterOrder="in0 in1"/>
  <wsdl:operation name="getProfileSoap" parameterOrder="in0 in1"/>
  <wsdl:operation name="isClusterUserSoap" parameterOrder="in0"/>
 </wsdl:portType>
 <wsdl:service name="WDSoapInterfaceService">
  <wsdl:port binding="impl:WebdialerSoapSoapBinding" name="WebdialerSoap"/>
 </wsdl:service>
</wsdl:definitions>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _echo(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin-1") if n else ""
        raw = self.requestline + "\r\n" + str(self.headers) + body
        self._send(200, "<html><body><pre>" + raw + "</pre></body></html>", "text/html")

    def do_GET(self):
        if MODE == "echo":
            self._echo()
            return
        path = self.path.split("?", 1)[0]

        if path == "/cucm-uds/version":
            self._send(200, UDS_VERSION, "application/xml")
            return

        if STATIC_WSDL and path == "/webdialer/wsdl/wd70.wsdl":
            self._send(200, WSDL, "text/xml")
            return

        if path in WEBDIALER_PATHS:
            if self.path.endswith("?wsdl"):
                self._send(200, WSDL, "text/xml")
            else:
                self._send(200, "<h1>WebdialerSoap</h1><p>Hi there, this is an AXIS service!</p>", "text/html")
            return

        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
