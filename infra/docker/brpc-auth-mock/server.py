#!/usr/bin/env python3
"""Apache bRPC server with authentication. Modes: vuln, vuln_internal (builtins on internal_port), patched, noauth, other (403 without the bRPC code)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("BRPC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    builtin_seen = False

    def do_GET(self):
        first = not getattr(self, "started", False)
        self.started = True
        if self.path == "/health" and MODE == "vuln_internal":
            self.builtin_seen = True
            return self._send(403, "[E1]Not allowed to access builtin services")
        if self.path == "/health":
            if first:
                self.builtin_seen = True
            return self._send(200, "OK")
        if MODE == "noauth" or (MODE in ("vuln", "vuln_internal") and self.builtin_seen) or self.headers.get("Authorization"):
            return self._send(404, "[127.0.0.1:8000][E1002]Fail to find method on `%s'" % self.path)
        self.close_connection = True
        if MODE == "other":
            return self._send(403, "Forbidden")
        return self._send(403, "[1004]Fail to authenticate")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
