#!/usr/bin/env python3
"""Capgo rescind_invitation mock (CVE-2026-56339).

CAPGO_RPC_MODE
  vuln      anon calls the function and gets NO_ORG
  patched   permission denied for the anon role
  norights  the function answers NO_RIGHTS
  catchall  every path answers the same page
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

KEY = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.noctis-mock-public-key"
MODE = os.environ.get("CAPGO_RPC_MODE", "patched")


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
        if MODE == "catchall":
            self._send(200, "<html>Capgo</html>", "text/html")
        elif self.path == "/functions/v1/private/config":
            self._send(200, json.dumps({"supaHost": "https://db.example.test", "supbaseId": "db", "supaKey": KEY}))
        else:
            self._send(404, '{"message":"Not found"}')

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            self._send(200, "<html>Capgo</html>", "text/html")
        elif self.path != "/rest/v1/rpc/rescind_invitation":
            self._send(404, '{"message":"Not found"}')
        elif self.headers.get("apikey") != KEY:
            self._send(401, '{"message":"No API key found in request"}')
        else:
            try:
                args = json.loads(raw)
                ok = isinstance(args["email"], str) and len(args["org_id"]) == 36
            except (ValueError, KeyError, TypeError):
                ok = False
            if not ok:
                self._send(400, '{"code":"22P02","message":"invalid input syntax"}')
            elif MODE == "vuln":
                self._send(200, '"NO_ORG"')
            elif MODE == "norights":
                self._send(200, '"NO_RIGHTS"')
            else:
                self._send(401, '{"code":"42501","message":"permission denied for function rescind_invitation"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
