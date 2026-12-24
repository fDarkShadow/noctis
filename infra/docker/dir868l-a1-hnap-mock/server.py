#!/usr/bin/env python3
"""Mock of the HNAP interface of a D-Link DIR-868L A1 (CVE-2025-63932).

DIR868LA1_MODE  "vuln" runs the expr of the SOAPAction header, "patched" answers 401 to it,
                "reflect" echoes the header back, "model" another vulnerable model, "b1" revision B1
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DIR868LA1_MODE", "patched")
MODEL = "DIR-865L" if MODE == "model" else "DIR-868L"
HW = "<HardwareVersion>B1</HardwareVersion>\n" if MODE == "b1" else ""
SETTINGS = """<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>
<GetDeviceSettingsResponse xmlns="http://purenetworks.com/HNAP1/">
<GetDeviceSettingsResult>OK</GetDeviceSettingsResult>
<VendorName>D-Link</VendorName>
<ModelName>%s</ModelName>
<FirmwareVersion>1.06, Wed 20 Nov 2013</FirmwareVersion>
%s</GetDeviceSettingsResponse></soap:Body></soap:Envelope>""" % (MODEL, HW)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        action = self.headers.get("SOAPAction", "")
        if self.path != "/HNAP1/":
            self._send(404, "Not found", "text/plain")
        elif not action:
            self._send(200, SETTINGS, "text/xml")
        elif MODE == "reflect":
            self._send(200, action, "text/plain")
        elif MODE == "patched":
            self._send(401, "Not Authorized", "text/html")
        else:
            found = re.search(r"expr (\d+) \\\* (\d+);", action)
            out = "%d\n" % (int(found.group(1)) * int(found.group(2))) if found else ""
            self._send(200, out, "noctis")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
