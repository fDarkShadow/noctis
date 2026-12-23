#!/usr/bin/env python3
"""mcp-memory-service OAuth endpoints (answers copied from 11.10.0 and 11.11.0)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MMS_MODE", "patched") == "vuln"
KEY = os.environ.get("MMS_DCR_KEY", "")
OTHER = os.environ.get("MMS_OTHER") == "1"
VERSION = os.environ.get("MMS_VERSION", "11.10.0" if VULN else "11.11.0")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, (dict, list)):
            body, ct = json.dumps(body, separators=(",", ":")), "application/json"
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api-overview":
            title = "Example Service" if OTHER else "MCP Memory Service v" + VERSION
            self._send(200, "<html><head><title>" + title + "</title></head></html>")
        else:
            self._send(404, {"detail": "Not Found"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/oauth/token":
            if not VULN and not KEY:
                self._send(400, {"detail": {"error": "unauthorized_client", "error_description": "The client_credentials grant is disabled while Dynamic Client Registration is open."}})
            else:
                self._send(401, {"detail": {"error": "invalid_client", "error_description": "Client authentication failed"}})
        elif self.path == "/oauth/register":
            if KEY:
                self._send(401, {"detail": {"error": "invalid_token", "error_description": "Registration key required. Provide Authorization: Bearer <registration-key>"}})
            else:
                self._send(400, {"detail": {"error": "invalid_client_metadata", "error_description": "Unsupported grant type: noctis_probe_unsupported. Supported: ['authorization_code', 'client_credentials', 'refresh_token']"}})
        else:
            self._send(404, {"detail": "Not Found"})

if __name__ == "__main__":
    serve(Handler, HTTPServer)
