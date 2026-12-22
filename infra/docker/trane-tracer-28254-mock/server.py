#!/usr/bin/env python3
"""Trane Tracer SC mock for CVE-2026-28254 (unprotected API route).

TRANE_MODE: vuln, patched (API needs a login), permission (oBIX error object), catchall
(every /evox route answers an object), other (not a Tracer SC).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TRANE_MODE", "patched")
UI = '<html><head><title>Tracer SC+</title></head><body></body></html>'
OBJ = '<obj href="/evox/tis/websocketTunnelStatus"><bool name="connected" val="false"/></obj>'
ERR = '<err is="obix:PermissionErr" display="Permission denied" val="denied"/>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/hui/index.html" and MODE != "other":
            return self._send(200, UI, "text/html")
        if p.startswith("/evox/"):
            if MODE == "catchall" or (p == "/evox/tis/websocketTunnelStatus" and MODE in ("vuln", "other")):
                return self._send(200, OBJ)
            if MODE == "permission":
                return self._send(200, ERR)
            if MODE == "patched":
                return self._send(401, "Unauthorized", "text/plain")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
