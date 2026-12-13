#!/usr/bin/env python3
"""CS121 UPS adapter mock (HyNetOS) — /admin/net.shtml behind HTTP Basic auth.

CS121_MODE:
  vuln     admin/cs121-snmp accepted, other passwords get 401
  patched  default password changed (401 for every login the scanner builds)
  always   the settings page is served to any request without credentials (must stay clean)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CS121_MODE", "patched")
HOME = "<html><head><title>CS121 SNMP/Web Adapter</title></head><body>Welcome</body></html>"
PAGE = ("<html><head><title>Network</title></head><body><h1>Security Settings</h1>"
        "<tr><td>Gateway Address</td><td>10.0.0.1</td></tr></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", "HyNetOS/2.0")
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            return self._send(200, HOME)
        if self.path != "/admin/net.shtml":
            return self._send(404, "Not found")
        if MODE == "always":
            return self._send(200, PAGE)
        auth = self.headers.get("Authorization", "")
        ok = False
        if MODE == "vuln" and auth.startswith("Basic "):
            try:
                ok = base64.b64decode(auth[6:]).decode() == "admin:cs121-snmp"
            except Exception:
                ok = False
        if ok:
            self._send(200, PAGE)
        else:
            self._send(401, "401 Unauthorized", {"WWW-Authenticate": 'Basic realm="CS121"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
