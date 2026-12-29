#!/usr/bin/env python3
"""Mock of the D-Link DIR-823 Pro web interface (CVE-2025-45729).

DIR823PRO_MODE  "vuln" Telnet settings answered without a login, "patched" 401,
                "model" another model that answers them, "catchall" the same page
                for every request, "enabled" Telnet already on
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DIR823PRO_MODE", "patched")
NAME = "DIR-859" if MODE == "model" else "DIR-823Pro"
LANG = '{\r\n\t"Login_Router_Name": "%s",\r\n}' % NAME
SOAP = '"http://purenetworks.com/HNAP1/GetTelnetSettings"'
CATCHALL = '<html><title>OK</title>"Login_Router_Name": "DIR-823Pro" GetTelnetSettings</html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, CATCHALL)
        if self.path == "/js/localization/en-us.js":
            return self._send(200, LANG, "application/javascript")
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "catchall":
            return self._send(200, CATCHALL)
        if self.path != "/HNAP1/":
            return self._send(404, "Not found")
        if MODE == "patched" or self.headers.get("SOAPAction") != SOAP:
            return self._send(401, "<title>401 Not Authorized</title>")
        state = "1" if MODE == "enabled" else "0"
        self._send(200, '{ "GetTelnetSettingsResponse": { "telnet_enabled": "%s", '
                        '"GetTelnetSettingsResult": "OK" } }' % state)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
