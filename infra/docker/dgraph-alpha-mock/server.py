#!/usr/bin/env python3
# Mock of the Dgraph Alpha HTTP port (CVE-2026-40173).
# vuln: /debug/pprof/cmdline returns the NUL separated command line with the token.
# patched: 404. notoken: command line without a token. other: another Go program.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DGRAPH_MODE", "patched")
# /health version (CVE-2026-54061); unset: no /health.
VERSION = os.environ.get("DGRAPH_VERSION", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        args = {
            "vuln": ["dgraph", "alpha", "--my=a:7080", "--security", "token=NoctisMockTok;whitelist=0.0.0.0/0"],
            "notoken": ["dgraph", "alpha", "--my=a:7080", "--security", "whitelist=0.0.0.0/0;"],
            "other": ["/usr/bin/exporter", "alpha", "--security", "token=abc;"],
        }.get(MODE)
        if self.path == "/health" and VERSION:
            return self._send(200, '[{"instance":"%s","status":"healthy","version":"v%s","uptime":15}]'
                              % (os.environ.get("DGRAPH_INSTANCE", "alpha"), VERSION), "application/json")
        if self.path == "/debug/pprof/cmdline" and args:
            return self._send(200, "\0".join(args))
        self._send(404, "404 page not found\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
