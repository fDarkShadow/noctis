#!/usr/bin/env python3
"""D-Link DIR-X4860 HNAP GetDeviceSettings (CVE-2024-45697 / -45698).

DIRX4860_MODE: vuln (1.04B04), patched (1.04B05), nobuild (1.04), other (DIR-X1860), catchall.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("DIRX4860_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "lighttpd"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/HNAP1/" and MODE != "catchall":
            return self._send(404, "Not found")
        model = "DIR-X1860" if MODE == "other" else "DIR-X4860"
        fw = {"patched": "1.04B05", "nobuild": "1.04"}.get(MODE, "1.04B04")
        self._send(200, '<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>'
                   '<GetDeviceSettingsResponse xmlns="http://purenetworks.com/HNAP1/"><GetDeviceSettingsResult>OK</GetDeviceSettingsResult>'
                   f"<ModelName>{model}</ModelName><FirmwareVersion>{fw}</FirmwareVersion><HardwareVersion>A1</HardwareVersion>"
                   "</GetDeviceSettingsResponse></soap:Body></soap:Envelope>", "text/xml")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
