#!/usr/bin/env python3
"""Langflow MCP server settings (CVE-2026-12940): auto login, /api/v2/mcp/servers and the PS4 expansion."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LANGFLOW_MODE", "patched")
VERSION = "1.10.1" if MODE in ("vuln", "noauto") else "1.10.2"
TOKEN = "eyJtb2NrIjoibm9jdGlzIn0.bm9jdGlzLWxhbmdmbG93.c2lnbmF0dXJl"
SERVERS = {}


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

    def _authed(self):
        if self.headers.get("Authorization") == "Bearer " + TOKEN:
            return True
        self._send(403, {"detail": "Not authenticated"})
        return False

    def _name(self):
        m = re.fullmatch(r"/api/v2/mcp/servers/([A-Za-z0-9_-]+)", self.path)
        return m.group(1) if m else None

    def do_GET(self):
        if self.path == "/api/v1/version":
            self._send(200, {"version": VERSION, "main_version": VERSION, "package": "Langflow"})
        elif self.path == "/api/v1/auto_login":
            if MODE == "noauto":
                self._send(403, {"detail": {"message": "Auto login is disabled."}})
            else:
                self._send(200, {"access_token": TOKEN, "refresh_token": None, "token_type": "bearer"})
        elif self.path.split("?")[0] == "/api/v2/mcp/servers":
            if not self._authed():
                return
            out = []
            for name, cfg in SERVERS.items():
                error = "Error loading server: Connection closed"
                env = cfg.get("env") or {}
                ps4 = env.get("PS4", "")
                if "xtrace" in env.get("SHELLOPTS", ""):
                    # bash expands PS4 before the command: emulate the arithmetic written to the MCP pipe.
                    m = re.search(r"NOCTIS%d.*?\$\(\((\d+)\*(\d+)\)\) >/proc/\$\$/fd/1", ps4)
                    if m and "read -r l" in ps4:
                        error = "Error loading server: NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
                out.append({"name": name, "mode": None, "toolsCount": None, "error": error})
            self._send(200, out)
        else:
            self._send(404, {"detail": "Not Found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        name = self._name()
        if not name:
            self._send(404, {"detail": "Not Found"})
            return
        if not self._authed():
            return
        cfg = json.loads(raw)
        if MODE == "patched" and {"SHELLOPTS", "PS4", "BASHOPTS"} & set(cfg.get("env") or {}):
            self._send(422, {"detail": "Environment variable 'SHELLOPTS' is not allowed for security reasons"})
            return
        SERVERS[name] = cfg
        self._send(200, cfg)

    def do_DELETE(self):
        if not self._authed():
            return
        SERVERS.pop(self._name(), None)
        self._send(200, None)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
