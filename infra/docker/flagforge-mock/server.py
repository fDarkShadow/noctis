#!/usr/bin/env python3
"""FlagForge badge template API (CVE-2025-61777). Modes (FLAGFORGE_MODE): vuln, patched (session required),
other (another site with the same API), catchall (FlagForge home, every path answers the same HTML)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FLAGFORGE_MODE", "patched")
TITLE = "Other Portal" if MODE == "other" else "FlagForge"
HOME = f"<html><head><title>{TITLE}</title></head><body></body></html>"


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
        if self.path == "/" or MODE == "catchall":
            self._send(200, HOME, "text/html")
        elif self.path == "/api/admin/badge-templates":
            if MODE == "patched":
                self._send(401, '{"success":false,"error":"Not authenticated"}')
            else:
                self._send(200, '{"success":true,"templates":[{"_id":"1","name":"First Blood","description":"d",'
                                '"icon":"i","color":"#8B5CF6","isActive":true}],"count":1}')
        else:
            self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
