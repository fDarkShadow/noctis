#!/usr/bin/env python3
"""Murrelektronik IMPACT67 Pro IO-Link REST identification (CVE-2025-41718)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

# vuln | patched | other (another vendor's IO-Link master)
MODE = os.environ.get("IMPACT67_MODE", "patched")
ARTICLE = os.environ.get("IMPACT67_ARTICLE", "54631")


def identification():
    other = MODE == "other"
    return {
        "macAddress": "00:0F:9E:00:00:01",
        "vendorName": "Other Automation" if other else "Murrelektronik GmbH",
        "orderCode": ARTICLE,
        "productName": "IMPACT67 Pro DIO8 IOL8",
        "firmwareRevision": os.environ.get(
            "IMPACT67_VERSION", "1.08.05" if MODE != "patched" else "1.08.06"
        ),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/iolink/v1/gateway/identification":
            return self._send(200, json.dumps(identification()))
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
