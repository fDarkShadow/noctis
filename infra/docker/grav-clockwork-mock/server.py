#!/usr/bin/env python3
"""Grav Clockwork profiler endpoint. Modes: vuln (1.7.53.5), patched (403), other (another Clockwork app)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GRAV_MODE", "patched")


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

    def do_GET(self):
        if self.path != "/__clockwork/latest":
            return self._send(404, "{}")
        if MODE == "patched":
            return self._send(403, '{"message":"Debugger metadata requires authentication","requires":["password"]}')
        message = "Laravel started" if MODE == "other" else "Grav v1.7.53.5 - PHP 8.3.6"
        self._send(200, '{"id":"1798042455-5102-1134482550","version":1,"type":"request","method":"GET",'
                        '"log":[{"message":"%s","level":"info"}]}' % message)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
