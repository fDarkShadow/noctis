#!/usr/bin/env python3
"""LogRhythm Network Monitor REST API mock (GET /api/systemInfo, JWT in the `token` header).

NETMON_MODE:
  vuln     the token signature is checked against a hardcoded secret: the public forged admin token is accepted
  patched  only a token minted by this appliance is accepted: 401 for anything else
  echo     honeypot that answers /api/systemInfo with the system information whatever the token
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("NETMON_MODE", "patched")
FORGED = "eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE0OTMzODU0MjAsImRhdGEiOnsidXNlcm5hbWUiOiJhZG1pbiIsInRpbWVUb1Jlc2V0UGFzcyI6ZmFsc2UsInJvbGUiOiJhZG1pbiIsImxpY2Vuc2VkIjp0cnVlfSwiZXhwIjoxNjUxMDY1NDIwfQ.oynktDKyLAE-NVy8nd9coUEF_E7XFCTXcukhZ1Rdo3bcSPnVCwvFQ-7UPFvjFGm5x8szX6A1hwJ-3EtE12ekuw"
INFO = {"licensedName": "LogRhythm Network Monitor", "versions": {"netmon": "3.3.1", "api": "1.0"}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != "/api/systemInfo":
            return self._send(404, {"error": "Not Found"})
        tok = self.headers.get("token", "")
        if MODE == "echo" or (MODE == "vuln" and tok == FORGED):
            return self._send(200, INFO)
        return self._send(401, {"error": "Unauthorized"})

    def do_POST(self):
        self._send(404, {"error": "Not Found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
