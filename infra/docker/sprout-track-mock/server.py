#!/usr/bin/env python3
"""Sprout Track notification status API (CVE-2026-77338), answers copied from sprouttrack/sprout-track 1.3.4 / 1.3.5.

SPROUT_MODE: vuln (tokens signed with the public default secret accepted), patched (refused),
open (no authentication asked at all, not reported), other (another product that asks authentication).
"""
import base64
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SPROUT_MODE", "patched")
SECRET = b"baby-tracker-jwt-secret"
STATUS = ('{"success":true,"data":{"enabled":false,"vapidConfigured":true,"cronSecretConfigured":true,"lastCronRun":null,'
          '"subscriptionCount":0,"failedSubscriptionCount":0}}')
DENIED = '{"success":false,"error":"Authentication required"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _signed(self):
        parts = self.headers.get("Authorization", "").removeprefix("Bearer ").split(".")
        if len(parts) != 3:
            return False
        sig = hmac.new(SECRET, (parts[0] + "." + parts[1]).encode(), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(sig).decode().rstrip("=") == parts[2]

    def do_GET(self):
        if self.path != "/api/notifications/status":
            self._send(404, '{"error":"Not found"}')
        elif MODE == "open" or (MODE == "vuln" and self._signed()):
            self._send(200, STATUS)
        elif MODE == "other":
            self._send(401, '{"message":"Unauthorized"}')
        else:
            self._send(401, DENIED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
