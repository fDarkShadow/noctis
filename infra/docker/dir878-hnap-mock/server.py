#!/usr/bin/env python3
"""Mock of the HNAP GetDeviceSettings reply of a D-Link DIR-878 (CVE-2025-60673).

DIR878_MODE  "vuln" A1 on 1.01, "patched" A1 on 1.10, "b1" revision B1 on 1.01,
             "model" another model on 1.01, "other" not an HNAP device
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DIR878_MODE", "patched")
MODEL = "DIR-882" if MODE == "model" else "DIR-878"
HW = "B1" if MODE == "b1" else "A1"
FW = "1.10" if MODE == "patched" else "1.01"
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
