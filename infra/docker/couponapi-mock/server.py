#!/usr/bin/env python3
"""WordPress mock with the Coupon API status route (CVE-2026-127023).

COUPONAPI_MODE: vuln (loose comparison) | patched (strict string comparison).
COUPONAPI_VARIANT: "subdir" (installed under /blog), "nokey" (no API key saved),
"catchall" (same status document whatever the key).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("COUPONAPI_MODE", "patched") == "vuln"
VARIANT = os.environ.get("COUPONAPI_VARIANT", "")
BASE = "/blog" if VARIANT == "subdir" else ""
KEY = None if VARIANT == "nokey" else "mock-api-key"


def loose_equal(value):
    """PHP 8 `value != stored` negated, for the JSON types the test can send."""
    if isinstance(value, bool):
        return value == bool(KEY)
    return value == KEY


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, document):
        data = json.dumps(document, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != f"{BASE}/" or url.query != "rest_route=/couponapi/v1/checkStatus":
            return self._send(404, {"code": "rest_no_route"})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            key = body["API_KEY"]
        except (ValueError, KeyError, TypeError):
            return self._send(400, {"code": "rest_missing_callback_param"})
        accepted = loose_equal(key) if VULN else (isinstance(key, str) and key == KEY)
        if VARIANT != "catchall" and not accepted:
            return self._send(200, {"API_KEY": "Incorrect API Key"})
        status = {"theme": "mock", "autopilot": "Off"}
        if KEY:
            status["API_KEY"] = KEY
        status["logs"] = []
        return self._send(200, status)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
