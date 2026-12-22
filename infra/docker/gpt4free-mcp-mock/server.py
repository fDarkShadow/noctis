#!/usr/bin/env python3
"""Mock gpt4free API (g4f) for CVE-2026-156570: unauthenticated POST /mcp shell_execute.

G4F_MODE:
  vuln     no API key, safe mode off: GET /mcp lists shell_execute, tools/call shell_execute runs
           `echo NOCTIS$((A+B))` and returns {stdout:"NOCTIS<A+B>"} in the MCP CallToolResult shape.
  safe     no API key, safe mode on (sandboxed): shell_execute is not listed and a call answers
           "Tool 'shell_execute' is disabled" (-32601), like gpt4free 9.2.8 in safe mode.
  apikey   G4F_API_KEY configured: every /mcp request answers 401 {"detail": "Invalid API key"}.
  other    another MCP server on /mcp (different server name) that exposes a shell_execute tool.
Serves HTTP:80 and HTTPS:443 (self-signed), per the noctis mock convention.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("G4F_MODE", "safe")
NAME = "other-mcp-server" if MODE == "other" else "gpt4free-mcp-server"
SHELL = MODE in ("vuln", "other")
_ECHO = re.compile(r"^echo NOCTIS\$\(\((\d+)\+(\d+)\)\)$")


def tools():
    t = [{"name": "web_search", "description": "Search the web", "inputSchema": {"type": "object"}}]
    if SHELL:
        t.append({"name": "shell_execute", "description": "Run a shell command", "inputSchema": {"type": "object"}})
    return t


class Handler(BaseHTTPRequestHandler):
    server_version = "uvicorn"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] != "/mcp":
            self._json(404, {"detail": "Not Found"})
        elif MODE == "apikey":
            self._json(401, {"detail": "Invalid API key"})
        else:
            self._json(200, {
                "protocol": "json-rpc-2.0", "endpoint": "/mcp", "websocket_endpoint": "/mcp",
                "server": {"name": NAME, "version": "9.2.8"}, "sandboxed": MODE == "safe",
                "safe_mode": MODE == "safe", "shell_execute": SHELL, "tools": tools(),
            })

    def do_POST(self):
        if self.path.split("?")[0] != "/mcp":
            return self._json(404, {"detail": "Not Found"})
        if MODE == "apikey":
            return self._json(401, {"detail": "Invalid API key"})
        n = int(self.headers.get("Content-Length", 0) or 0)
        try:
            req = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return self._json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
        rid, method, params = req.get("id"), req.get("method"), req.get("params") or {}
        if method == "initialize":
            res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": NAME, "version": "9.2.8"}}
        elif method == "tools/list":
            res = {"tools": tools()}
        elif method == "tools/call":
            if params.get("name") != "shell_execute" or not SHELL:
                msg = "Tool 'shell_execute' is disabled: the server runs in safe mode" if params.get("name") == "shell_execute" else "Tool not found"
                return self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": msg}})
            cmd = (params.get("arguments") or {}).get("command", "")
            m = _ECHO.match(cmd.strip())
            out = "NOCTIS%d\n" % (int(m.group(1)) + int(m.group(2))) if m else ""
            data = {"command": cmd, "cwd": "/app/workspace", "exit_code": 0, "stdout": out, "stderr": ""}
            res = {"content": [{"type": "text", "text": json.dumps(data, indent=2)}], "isError": False, "structuredContent": data}
        else:
            return self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Method not found: %s" % method}})
        self._json(200, {"jsonrpc": "2.0", "id": rid, "result": res})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
