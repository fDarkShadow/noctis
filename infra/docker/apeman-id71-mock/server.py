#!/usr/bin/env python3
"""Apeman ID71 ONVIF device service (CVE-2025-11852).

APEMAN_MODE=vuln answers device information and media profiles without credentials, patched asks for them.
APEMAN_FIRMWARE changes the announced firmware.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("APEMAN_MODE", "patched") == "vuln"
FIRMWARE = os.environ.get("APEMAN_FIRMWARE", "218.53.203.117")
ENV = ('<?xml version="1.0" encoding="UTF-8"?><SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" '
       'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" xmlns:trt="http://www.onvif.org/ver10/media/wsdl">'
       "<SOAP-ENV:Body>{}</SOAP-ENV:Body></SOAP-ENV:Envelope>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/soap+xml; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        req = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != "/onvif/device_service":
            self._send(404, "Not found")
        elif "GetDeviceInformation" in req:
            self._send(200, ENV.format("<tds:GetDeviceInformationResponse><tds:Manufacturer>IPCamera</tds:Manufacturer>"
                                       f"<tds:FirmwareVersion>{FIRMWARE}</tds:FirmwareVersion>"
                                       "</tds:GetDeviceInformationResponse>"))
        elif "GetProfiles" in req and VULN:
            self._send(200, ENV.format('<trt:GetProfilesResponse><trt:Profiles fixed="true" token="PROFILE_000">'
                                       "</trt:Profiles></trt:GetProfilesResponse>"))
        elif "GetProfiles" in req:
            self._send(401, ENV.format("<SOAP-ENV:Fault><SOAP-ENV:Reason>NotAuthorized</SOAP-ENV:Reason></SOAP-ENV:Fault>"))
        else:
            self._send(400, "Bad request")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
