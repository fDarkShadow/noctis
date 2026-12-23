#!/usr/bin/env python3
"""OpenMed REST service. MODE: vuln (1.5.1), patched (1.5.2), other (another service with the same version field)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OPENMED_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path != "/health":
            self._send(404, '{"detail":"Not Found"}')
            return
        service = "other-api" if MODE == "other" else "openmed-rest"
        version = "1.5.2" if MODE == "patched" else "1.5.1"
        self._send(200, '{"status":"ok","service":"%s","version":"%s","profile":"default"}' % (service, version))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
