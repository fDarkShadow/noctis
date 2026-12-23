#!/usr/bin/env python3
"""PraisonAI Call API mock (CVE-2026-61435).

PRAISONAI_CALL_MODE
  vuln      auth disabled, the localhost guard trusts the Host header
  patched   refused whatever the Host header
  open      agent list served to any Host (not the Host header bypass)
  catchall  every path answers the same page
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PRAISONAI_CALL_MODE", "patched")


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
        agents = '{"agents":["mock-agent"],"count":1,"status":"success"}'
        refused = '{"detail":"PRAISONAI_CALL_AUTH=disabled is only permitted for localhost binding"}'
        host = (self.headers.get("Host") or "").split(":")[0]
        if MODE == "catchall":
            self._send(200, "<html>PraisonAI</html>", "text/html")
        elif self.path != "/api/v1/agents":
            self._send(404, '{"detail":"Not Found"}')
        elif MODE == "open" or (MODE == "vuln" and host == "127.0.0.1"):
            self._send(200, agents)
        else:
            self._send(503, refused)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
