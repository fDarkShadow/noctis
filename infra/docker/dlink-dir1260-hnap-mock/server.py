#!/usr/bin/env python3
"""D-Link DIR-1260 HNAP GetDeviceSettings (CVE-2022-50596). Modes: vuln, patched (1.21), hotfix (1.02B06), other (DIR-1360), catchall."""
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("DIR1260_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "lighttpd"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def do_POST(self):
        self._body()
        if self.path != "/HNAP1/" and MODE != "catchall":
            return self._send(404, "Not found")
        model = "DIR-1360" if MODE == "other" else "DIR-1260"
        fw = {"vuln": "1.20B05", "catchall": "1.20B05", "other": "1.02", "hotfix": "1.02B06", "nobuild": "1.02"}.get(MODE, "1.21")
        self._send(200, '<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>'
                   '<GetDeviceSettingsResponse xmlns="http://purenetworks.com/HNAP1/"><GetDeviceSettingsResult>OK</GetDeviceSettingsResult>'
                   f"<ModelName>{model}</ModelName><FirmwareVersion>{fw}</FirmwareVersion><HardwareVersion>A1</HardwareVersion>"
                   "</GetDeviceSettingsResponse></soap:Body></soap:Envelope>", "text/xml")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
