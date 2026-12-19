#!/usr/bin/env python3
"""UPnP device description mock (HTTP:80 + HTTPS:443), GET /rootDesc.xml.

UPNP_MODE:
  vuln     - /rootDesc.xml returns a UPnP device description
  patched  - no description served (404)
  echo     - every path returns the description (control must suppress it)
  partial  - /rootDesc.xml returns 200 XML without the UPnP device namespace
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("UPNP_MODE", "patched")
DESC = """<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion>
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>Noctis Router</friendlyName><manufacturer>Noctis</manufacturer><modelName>NX-1</modelName>
</device></root>"""
PARTIAL = '<?xml version="1.0"?><root><note>not a upnp device</note></root>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, DESC)
        if path == "/rootDesc.xml":
            if MODE == "vuln":
                return self._send(200, DESC)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
