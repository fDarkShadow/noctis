#!/usr/bin/env python3
# DASAN H660WM UPnP IGD: description plus GetCommonLinkProperties. Patched mode refuses the action
# without credentials; DASAN_VARIANT=other is another vendor's gateway that answers it.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("DASAN_MODE", "patched") == "vuln"
OTHER = os.environ.get("DASAN_VARIANT", "") == "other"
VENDOR, MODEL = ("Example", "IGD100") if OTHER else ("DASAN", "H660WM")
NS = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"
DESC = f"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>{MODEL}</friendlyName>
<manufacturer>{VENDOR}</manufacturer>
<modelName>{MODEL}</modelName>
</device>
</root>
"""
REPLY = f"""<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<u:GetCommonLinkPropertiesResponse xmlns:u="{NS}">
<NewWanAccessType>Ethernet</NewWanAccessType>
<NewPhysicalLinkStatus>Up</NewPhysicalLinkStatus>
</u:GetCommonLinkPropertiesResponse>
</s:Body></s:Envelope>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/gatedesc.xml":
            self._send(200, DESC)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        action = self.headers.get("SOAPAction", "").strip('"')
        if self.path != "/upnp/control/WANCommonIFC1" or action != f"{NS}#GetCommonLinkProperties":
            self._send(404, "Not found")
        elif VULN or OTHER:
            self._send(200, REPLY)
        else:
            self._send(401, "Unauthorized")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
