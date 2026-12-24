#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# CHARX JupiCore REST API: the controller list with firmware_version.
MODE = os.environ.get("CHARX_MODE", "patched")
# patched: 1.9.1 rejects anonymous requests. CHARX_FW overrides the version of an open API.
FW = os.environ.get("CHARX_FW", "1.8.1" if MODE == "vuln" else "")


class Handler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        if not isinstance(body, bytes):
            body = (body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/v1.0/charging-controllers":
            return self._send(404, {"error": "not found"})
        if not FW:
            return self._send(401, {"error": "unauthorized"})
        if os.environ.get("CHARX_OTHER"):
            return self._send(200, {"a1": {"device_uid": "a1", "firmware_version": "1.0.0"}})
        body = {"a1b2c3": {
            "device_name": "ev1", "device_type": "CHARX SEC-3100", "device_uid": "a1b2c3",
            "firmware_version": FW, "hardware_version": "02", "parent_device_uid": "a1b2c3", "position": 1}}
        if os.environ.get("CHARX_FW2"):  # a second controller of the same station
            body["d4e5f6"] = dict(body["a1b2c3"], device_uid="d4e5f6", position=2,
                                  firmware_version=os.environ["CHARX_FW2"])
        self._send(200, body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)

