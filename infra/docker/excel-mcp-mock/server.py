#!/usr/bin/env python3
"""Excel MCP Server (Streamable HTTP) mock. Replies copied from excel-mcp-server 0.1.7 / 0.1.8."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EXCEL_MCP_MODE", "patched")
SID = "0f6b2c9d4e8a4b1c9a7d3e5f1b2c4d6e"
READY = set()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _event(self, obj, extra=None):
        self._send(200, "event: message\r\ndata: " + json.dumps(obj, separators=(",", ":")) + "\r\n\r\n",
                   "text/event-stream", extra)

    def do_GET(self):
        self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/mcp":
            return self._send(404, "Not Found", "text/plain")
        try:
            req = json.loads(raw)
            method, rid = req["method"], req.get("id")
        except (ValueError, KeyError, TypeError):
            return self._send(400, "{}")
        if method == "initialize":
            # MODE=other: an unrelated MCP server whose tool errors quote the same parser text
            name = "spreadsheet-tools" if MODE == "other" else "excel-mcp"
            return self._event({"jsonrpc": "2.0", "id": rid, "result": {
                "protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                "serverInfo": {"name": name, "version": "1.30.0"}}}, {"mcp-session-id": SID})
        if self.headers.get("mcp-session-id") != SID:
            return self._send(400, '{"error":"missing session"}')
        if method == "notifications/initialized":
            READY.add(SID)
            return self._send(202, "")
        if SID not in READY:
            return self._event({"jsonrpc": "2.0", "id": rid, "error": {
                "code": -32602, "message": "Received request before initialization was complete"}})
        path = req.get("params", {}).get("arguments", {}).get("filepath", "")
        if MODE in ("vuln", "other") and path == "/etc/passwd":
            text, err = ("Error: openpyxl does not support  file format, please check you can open it with "
                         "Excel first. Supported formats are: .xlsx,.xlsm,.xltx,.xltm"), False
        elif MODE == "vuln_windows" and path == "C:\\Windows\\win.ini":
            text, err = ("Error: openpyxl does not support .ini file format, please check you can open it with "
                         "Excel first. Supported formats are: .xlsx,.xlsm,.xltx,.xltm"), False
        elif MODE in ("vuln", "vuln_windows"):
            text, err = "Error: File not found: " + path, False
        else:
            text, err = ("Error executing tool get_workbook_metadata: Invalid filename: %s, must be relative "
                         "to EXCEL_FILES_PATH" % path), True
        self._event({"jsonrpc": "2.0", "id": rid, "result": {
            "content": [{"type": "text", "text": text}], "isError": err}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
