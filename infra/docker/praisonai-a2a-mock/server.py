#!/usr/bin/env python3
"""PraisonAI A2A server mock for CVE-2026-47391.

vuln    : eval() example, /a2a open
patched : rewritten example (tool described as safe), /a2a open
auth    : eval() example with auth_token set
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PRAISONAI_A2A_MODE", "patched")
DESC = "Calculate a mathematical expression safely." if MODE == "patched" else "Calculate a mathematical expression."


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/.well-known/agent.json":
            return self._send(404, {"detail": "Not Found"})
        self._send(200, {"name": "Research Assistant", "version": "1.0.0", "skills": [
            {"id": "calculate", "name": "calculate", "description": DESC, "tags": ["tool"]}],
            "provider": {"name": "PraisonAI"}})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/a2a":
            return self._send(404, {"detail": "Not Found"})
        if MODE == "auth":
            return self._send(401, {"detail": "Authorization required"})
        task = json.loads(raw or b"{}").get("params", {}).get("id")
        self._send(200, {"jsonrpc": "2.0", "id": "1", "error": {"code": -32000, "message": f"Task not found: {task}"}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
