#!/usr/bin/env python3
"""PraisonAI AgentOS mock (CVE-2026-61426), reply shapes taken from praisonai 1.7.2.

PRAISONAI_AGENTOS_MODE
  vuln      / and /api/agents answer without credentials
  patched   an API key is configured: 401 on both
  other     another application that also has /api/agents
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PRAISONAI_AGENTOS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "patched":
            return self._send(401, '{"error":"Unauthorized"}')
        if self.path == "/":
            if MODE == "other":
                return self._send(200, '{"name":"inventory","status":"running"}')
            return self._send(200, '{"name":"PraisonAI App","status":"running","agents":["assistant"],"teams":0,"flows":0}')
        if self.path == "/api/agents":
            return self._send(200, '{"agents":[{"name":"assistant","role":null,"instructions":"Be helpful"}]}')
        self._send(404, '{"error":"Not Found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
