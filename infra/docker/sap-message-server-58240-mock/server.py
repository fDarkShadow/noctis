#!/usr/bin/env python3
"""SAP start service mock (CVE-2026-58240): SAPControl GetVersionInfo.

SAPMS_MODE: vuln (kernel 916 patch 99) or patched (916 patch 100).
SAPMS_KERNEL overrides the reported "release, patch N".
SAPMS_VARIANT: dialog (instance without msg_server), other (no SAP).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SAPMS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("SAPMS_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if VARIANT == "other" or "GetVersionInfo" not in body:
            self._send(404, "Not found")
            return
        kernel = os.environ.get("SAPMS_KERNEL") or ("916, patch 99" if VULN else "916, patch 100")
        names = ["sapstartsrv", "enq_server"] + ([] if VARIANT == "dialog" else ["msg_server"])
        items = "".join(
            f"<item><Filename>/usr/sap/NOC/ASCS01/exe/{n}</Filename><VersionInfo>{kernel}, changelist 2200000, "
            "RKS compatibility level 1, optU, linuxx86_64</VersionInfo><Time>2026 01 01 00:00:00</Time></item>"
            for n in names)
        self._send(200, '<?xml version="1.0" encoding="UTF-8"?><SOAP-ENV:Envelope '
                   'xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/" xmlns:SAPControl="urn:SAPControl">'
                   f"<SOAP-ENV:Body><SAPControl:GetVersionInfoResponse><version>{items}</version>"
                   "</SAPControl:GetVersionInfoResponse></SOAP-ENV:Body></SOAP-ENV:Envelope>", "text/xml; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
