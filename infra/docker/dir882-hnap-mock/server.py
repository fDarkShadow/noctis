#!/usr/bin/env python3
"""Mock of the HNAP GetDeviceSettings reply of a D-Link DIR-882 (CVE-2025-60697, 60698, 60700, 60701).

DIR882_MODE  "vuln" A1 on 1.02, "patched" A1 on 1.30, "b1" revision B1 on 1.02,
             "model" another model on 1.02, "other" not an HNAP device
HNAP_MODEL, HNAP_FW  override the model and firmware version (DIR-878, CVE-2025-60672)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DIR882_MODE", "patched")
MODEL = "DIR-878" if MODE == "model" else "DIR-882"
HW = "B1" if MODE == "b1" else "A1"
FW = "1.30" if MODE == "patched" else "1.02"
MODEL = os.environ.get("HNAP_MODEL") or MODEL
FW = os.environ.get("HNAP_FW") or FW
REPLY = """<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>
<GetDeviceSettingsResponse xmlns="http://purenetworks.com/HNAP1/">
<GetDeviceSettingsResult>OK</GetDeviceSettingsResult>
<Type>WirelessRouter</Type><VendorName>D-Link</VendorName>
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
