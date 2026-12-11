#!/usr/bin/env python3
"""D-Link DAP-1320 mock — /uplink_info.xml Wi-Fi credential disclosure (CVE-2019-17505).

DAP1320_MODE=vuln     /uplink_info.xml is served without authentication.
DAP1320_MODE=patched  the file requires a login (401).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("DAP1320_MODE", "patched") == "vuln"

UPLINK = (
    '<?xml version="1.0" encoding="UTF-8"?>\n<uplink>\n'
    "<wlan0_ssid>mock-home-net</wlan0_ssid>\n"
    "<wlan0_psk_pass_phrase>mock-not-a-real-psk</wlan0_psk_pass_phrase>\n"
    "</uplink>\n"
)
HOME = "<html><head><title>D-LINK SYSTEMS, INC. | WIRELESS AP | LOGIN</title></head><body>DAP-1320</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ("/", "/index.html"):
            self._send(200, HOME)
        elif path == "/uplink_info.xml":
            if VULN_MODE:
                self._send(200, UPLINK, "text/xml")
            else:
                self._send(401, "<html><body>Unauthorized</body></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
