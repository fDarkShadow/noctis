#!/usr/bin/env python3
"""FortiClient EMS certificate API mock (CVE-2026-35616). Modes: vuln, patched, other (500 on any spoofed header)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _msg(self, code, text):
        self._send(code, json.dumps({"result": {"retval": -1, "message": text}}))

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        spoofed = self.headers.get("X-SSL-CLIENT-VERIFY") == "SUCCESS"
        if MODE == "other":
            self._msg(500 if spoofed else 401, "Authentication required.")
        elif self.path != "/api/v1/fabric_device_auth/fortigate/init":
            self._msg(404, "Not found")
        elif spoofed and MODE == "vuln":
            self._msg(500, "Server encountered an error, please try again later.")
        else:
            self._msg(401, "Certificate not found in request header.")

    def do_GET(self):
        self._send(404, "{}")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
