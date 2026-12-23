#!/usr/bin/env python3
"""WordPress with the Newfold data module (CVE-2026-80099). Modes: vuln, patched, catchall."""
import hashlib
import json
import ssl
import time
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NEWFOLD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, '{"id":1}')
        if self.path != "/?rest_route=/wp/v2/users/me&_fields=id":
            return self._send(404, '{"code":"rest_no_route"}')
        if MODE == "vuln" and self._signed():
            return self._send(200, '{"id":1}')
        self._send(401, '{"code":"rest_not_logged_in","message":"You are not currently logged in."}')

    def _signed(self):
        scheme = "https" if isinstance(self.connection, ssl.SSLSocket) else "http"
        # PHP getallheaders() keeps the case as received, and the module asks for "X-Timestamp".
        ts = dict(self.headers.items()).get("X-Timestamp", "")
        if not ts.isdigit() or abs(time.time() - int(ts)) > 300:
            return False
        data = json.dumps({"method": "GET", "url": f"{scheme}://{self.headers.get('Host')}{self.path}",
                           "body": "", "timestamp": ts}, separators=(",", ":")).replace("/", "\\/")
        salt = hashlib.sha256(b"").hexdigest()
        token = hashlib.sha256((hashlib.sha256(data.encode()).hexdigest() + salt).encode()).hexdigest()
        return self.headers.get("Authorization") == "Bearer " + token

if __name__ == "__main__":
    serve(Handler, HTTPServer)
