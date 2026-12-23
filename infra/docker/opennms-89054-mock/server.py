#!/usr/bin/env python3
"""OpenNMS PATCH authorization mock. MOCK_MODE: vuln, patched, root (vuln served at /), other (answers 400)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        if code == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="OpenNMS Realm"')
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PATCH(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        base = "" if MODE == "root" else "/opennms"
        if MODE == "other":
            return self._send(400, '{"error":"bad request"}')
        if self.path != base + "/api/v2/eventconf/sources/status":
            return self._send(404, "")
        if MODE == "patched":
            return self._send(401, "")
        self._send(400, "The 'enabled' flag must be provided (true/false).")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
