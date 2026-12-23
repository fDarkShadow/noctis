#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# Spikster API: /api/servers, open on the vulnerable build.
MODE = os.environ.get("SPIKSTER_MODE", "patched")
SERVERS = [{"server_id": "cipiserverid", "name": "This VPS!", "ip": "203.0.113.7", "provider": None,
            "location": None, "default": 1, "status": 1, "sites": 0}]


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
        if os.environ.get("SPIKSTER_CATCHALL"):
            return self._send(200, SERVERS)
        if self.path == "/api/servers":
            if MODE == "vuln":
                return self._send(200, SERVERS)
            return self._send(401, {"message": "Unauthenticated."})
        self._send(404, {"message": "The route could not be found."})


if __name__ == "__main__":
    serve(Handler, HTTPServer)

