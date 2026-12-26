#!/usr/bin/env python3
"""CasGate mock for CVE-2024-36108.

MOCK_MODE: vuln (anonymous/anonymous opens the list), patched (refused both times), open (the list is public without
the parameter, so nothing is proven), reflect (any request answers status ok), array (vulnerable old Casdoor: the
list comes back as a bare JSON array).
"""
import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        ok = json.dumps({"status": "ok", "msg": "", "data": [], "data2": None}, indent=2)
        denied = json.dumps({"status": "error", "msg": "Unauthorized operation", "data": None, "data2": None}, indent=2)
        path, _, query = self.path.partition("?")
        if MODE in ("open", "reflect"):
            return self._send(200, ok, "application/json")
        if path != "/api/get-global-providers":
            return self._send(404, "Not found")
        if MODE == "vuln" and query == "id=anonymous/anonymous":
            return self._send(200, ok, "application/json")
        if MODE == "array" and query == "id=anonymous/anonymous":
            return self._send(200, "[]", "application/json")
        self._send(403, denied, "application/json")


if __name__ == "__main__":
    serve(Handler, Server)
