#!/usr/bin/env python3
"""OpenAgents Workspace backend mock (CVE-2026-108739).

OA_MODE: vuln, patched (401), empty (vulnerable code, no workspace).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OA_MODE", "patched")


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
        if self.path != "/v1/workspaces":
            return self._send(404, "{}")
        if MODE == "patched":
            return self._send(401, '{"code":401,"message":"Invalid identity token","data":null}')
        item = '{"workspaceId":"1","slug":"a","name":"Lab","creatorEmail":"a@example.invalid","settings":{}}'
        self._send(200, '{"code":0,"message":"ok","data":[%s]}' % ("" if MODE == "empty" else item))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
