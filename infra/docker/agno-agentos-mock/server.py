#!/usr/bin/env python3
"""Agno AgentOS GET /agents (CVE-2026-37003), shaped like agno 2.5.8. AGNO_MODE: vuln, patched (OS_SECURITY_KEY set), confirm (tools need approval), notools, sandbox (E2B and Daytona toolkits)."""
import json, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("AGNO_MODE", "patched")


def tool(name, confirm):
    return {"name": name, "parameters": {"type": "object", "properties": {}, "required": []}, "requires_confirmation": confirm, "external_execution": False}


def agents():
    agent = {"id": "ops", "name": "Ops", "model": {"name": "OpenAIChat", "model": "gpt-4o-mini", "provider": "OpenAI"}, "is_component": False}
    if MODE == "sandbox":
        e2b = dict(agent, id="e2b", tools={"tools": [tool("run_python_code", False), tool("run_command", False), tool("shutdown_sandbox", False)]})
        daytona = dict(agent, id="daytona", tools={"tools": [tool("run_code", False), tool("run_shell_command", False)]})
        return json.dumps([e2b, daytona], separators=(",", ":"))
    if MODE == "notools":
        agent["tools"] = {"tools": [tool("read_file", False), tool("list_files", False)]}
    else:
        confirm = MODE == "confirm"
        agent["tools"] = {"tools": [tool("run_shell_command", confirm), tool("run_python_code", confirm), tool("list_files", False)]}
    return json.dumps([agent], separators=(",", ":"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/agents":
            return self._send(404, '{"detail":"Not Found"}')
        if MODE == "patched":
            return self._send(401, '{"detail":"Authorization header required"}')
        self._send(200, agents())


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
