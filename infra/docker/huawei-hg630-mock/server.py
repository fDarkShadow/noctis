#!/usr/bin/env python3
"""Huawei HG630 V2 device information API (CVE-2020-37220).

HG630_MODE  vuln        /api/system/deviceinfo answers without a session
            patched     401 without a session
            everywhere  every path returns the device information
            other       another router model
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("HG630_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path != "/api/system/deviceinfo" and MODE != "everywhere":
            return self._send(404, "Not found", "text/plain")
        if MODE == "patched":
            return self._send(401, "Unauthorized", "text/plain")
        model = "HG532e" if MODE == "other" else "HG630 V2"
        info = {"DeviceName": model, "SerialNumber": "NOCTISMOCK000001", "HardwareVersion": "VER.B", "UpTime": 100}
        self._send(200, "while(1); /*" + json.dumps(info) + "*/", "application/javascript")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
