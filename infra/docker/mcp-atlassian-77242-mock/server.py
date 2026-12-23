#!/usr/bin/env python3
"""mcp-atlassian streamable HTTP mock (CVE-2026-77242).

MCP_MODE: vuln (0.21.x), patched (0.22.0), ignore (URL headers not read,
anonymous sessions allowed), other (another MCP server that validates schemes).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MCP_MODE", "patched")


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

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/mcp":
            return self._send(404, "{}")
        url = self.headers.get("X-Atlassian-Jira-Url", "")
        error = None
        if MODE != "ignore" and not url.startswith(("http://", "https://")):
            error = "Blocked scheme: ftp (only http/https allowed)"
        elif MODE == "patched" and "\\" in url:
            error = "Blocked backslash in URL authority"
        if error:
            return self._send(401, '{"error": "Forbidden: Invalid Jira URL - %s"}' % error)
        name = "Other MCP" if MODE == "other" else "Atlassian MCP"
        self._send(200, 'event: message\r\ndata: {"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"%s","version":"2.14.0"}}}\r\n\r\n' % name, "text/event-stream")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
