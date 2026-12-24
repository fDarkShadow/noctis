#!/usr/bin/env python3
"""Mock of the HNAP GetDeviceSettings reply of a D-Link DIR-868L (CVE-2025-55583).

DIR868L_MODE  "vuln" B1 on 2.05, "patched" B1 on 2.20, "a1" revision A1 on 2.05,
              "model" another model on 2.05, "other" not an HNAP device
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DIR868L_MODE", "patched")
MODEL = "DIR-865L" if MODE == "model" else "DIR-868L"
HW = "A1" if MODE == "a1" else "B1"
FW = "2.20" if MODE == "patched" else "2.05"
REPLY = """<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>
<GetDeviceSettingsResponse xmlns="http://purenetworks.com/HNAP1/">
<GetDeviceSettingsResult>OK</GetDeviceSettingsResult>
<Type>GatewayWithWiFi</Type><VendorName>D-Link</VendorName>
<ModelName>%s</ModelName>
<FirmwareVersion>%s</FirmwareVersion>
<HardwareVersion>%s</HardwareVersion>
</GetDeviceSettingsResponse></soap:Body></soap:Envelope>""" % (MODEL, FW, HW)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == "/HNAP1/" and MODE != "other"
        data = (REPLY if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/xml" if found else "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
