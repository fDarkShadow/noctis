#!/usr/bin/env python3
"""Hermes WebUI login page, onboarding probe and terminal input. HERMES_VERSION picks the behaviour (and HERMES_AUTH=1 a password)."""
import ipaddress
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("HERMES_VERSION") or ("0.51.306" if os.environ.get("HERMES_MODE") == "vuln" else "0.51.788")
NUM = tuple(int(x) for x in VERSION.split("."))
AUTH = os.environ.get("HERMES_AUTH") == "1"
OTHER = os.environ.get("HERMES_OTHER") == "1"
# Every client is treated as a LAN host, so the result does not depend on how the container network rewrites the source address.
PEER = "192.168.1.50"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _local(self):
        xff = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        if NUM < (0, 51, 307):
            ip = xff or PEER
        else:
            if xff:
                return ipaddress.ip_address(PEER).is_loopback
            ip = PEER
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return addr.is_loopback or addr.is_private

    def do_GET(self):
        if OTHER:
            return self._send(200, "<html><title>Other app</title></html>", "text/html")
        if self.path == "/login":
            return self._send(200, "<html><head><title>Hermes - Sign in</title></head><body>"
                                   f'<script src="static/login.js?v=v{VERSION}"></script></body></html>', "text/html")
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if OTHER:
            return self._send(404, {"error": "not found"})
        if AUTH:
            return self._send(401, {"error": "Authentication required"})
        if self.path == "/api/onboarding/probe":
            if not self._local():
                return self._send(403, {"error": "Onboarding probe is only available from local networks when auth is not enabled."})
            return self._send(200, {"ok": False, "error": "invalid_url", "detail": "base_url is required"})
        if self.path == "/api/terminal/input":
            if NUM >= (0, 51, 788) and not self._local():
                return self._send(403, {"error": "Embedded terminal is only available from local networks when authentication is not configured."})
            return self._send(404, {"error": "'terminal not running'"})
        return self._send(404, {"error": "not found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
