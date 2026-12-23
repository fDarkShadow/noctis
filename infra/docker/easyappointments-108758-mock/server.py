#!/usr/bin/env python3
"""Easy!Appointments booking/register mock (CVE-2026-108758).

EA_MODE: vuln (1.6.0), patched (1.6.1).
"""
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        q = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if self.path != "/index.php/booking/register":
            return self._send(404, "Not found", "text/html")
        if "csrf_cookie=" + q.get("csrf_token", [""])[0] not in self.headers.get("Cookie", ""):
            return self._send(500, '{"success":false,"message":"Security validation failed."}')
        if MODE == "patched" and not q.get("post_data[appointment_hash]"):
            return self._send(500, '{"success":false,"message":"Appointment hash is required for updates."}')
        sid = q.get("post_data[appointment][id_services]", [""])[0]
        self._send(500, '{"success":false,"message":"The provided service ID was not found in the database: %s"}' % sid)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
