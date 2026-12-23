#!/usr/bin/env python3
"""Unisys WebPerfect licence service mock (CVE-2026-39907).

WPI_MODE: vuln (processes anonymous ReadLicense), patched (rejects it with a SOAP fault),
catchall (answers every path with the licence error).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WPI_MODE", "patched")
SERVICE = "/Unisys.SOAVision.PiLicFileService/Service"


def envelope(text):
    return ('<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Reason>'
            '<s:Text>%s</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>' % text)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/soap+xml; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "catchall":
            return self._send(500, envelope("8 CANNOT READ FILE"))
        if self.path != SERVICE:
            return self._send(404, "")
        if MODE == "vuln" and "ReadLicense" in body and "<LFName>" in body:
            return self._send(500, envelope("8 CANNOT READ FILE"))
        return self._send(500, envelope("Access is denied."))

    def do_GET(self):
        self._send(404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
