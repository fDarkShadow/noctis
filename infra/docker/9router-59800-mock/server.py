#!/usr/bin/env python3
"""9Router 0.4.41 / 0.4.45 (CVE-2026-59800), replies copied from the npm builds.

MOCK_VARIANT: other (another product), darwin (vulnerable build on macOS), sudo (sudo prompts),
nologin (route open on both builds: the test must still not call it on 0.4.45), old (0.3.83, before the route existed).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("ROUTER_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "other":
            self._send(200, "<html><head><title>Router</title></head></html>")
        elif self.path == "/login":
            self._send(200, "<!DOCTYPE html><html><head><title>9Router - AI Infrastructure Management</title></head></html>")
        elif self.path == "/api/version":
            current = "0.3.83" if VARIANT == "old" else "0.4.41" if VULN else "0.4.45"
            self._send(200, json.dumps({"currentVersion": current, "latestVersion": "0.6.5", "hasUpdate": True},
                                       separators=(",", ":")), "application/json")
        elif self.path == "/api/tunnel/tailscale-check" and (VULN or VARIANT == "nologin"):
            platform = "darwin" if VARIANT == "darwin" else "linux"
            self._send(200, json.dumps({"installed": False, "loggedIn": False, "platform": platform},
                                       separators=(",", ":")), "application/json")
        elif self.path.startswith("/api/"):
            self._send(401, '{"error":"Unauthorized"}', "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if not (VULN or VARIANT == "nologin") or self.path != "/api/tunnel/tailscale-install":
            return self._send(401, '{"error":"Unauthorized"}', "application/json")
        out = 'event: progress\ndata: {"message":"Downloading install script..."}\n\n'
        out += 'event: progress\ndata: {"message":"Running install script..."}\n\n'
        match = re.search(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", body)
        if VARIANT == "sudo" or not match:
            out += 'event: error\ndata: {"error":"Wrong sudo password"}\n\n'
        else:
            product = int(match.group(1)) * int(match.group(2))
            out += 'event: progress\ndata: {"message":"NOCTIS%d"}\n\n' % product
            out += 'event: error\ndata: {"error":"Exit code 7"}\n\n'
        self._send(200, out, "text/event-stream")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
