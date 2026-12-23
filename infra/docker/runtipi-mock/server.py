#!/usr/bin/env python3
"""Runtipi API mock (CVE-2026-25116). RUNTIPI_MODE: vuln (handler runs, app not found) / patched (401) /
dberror (vuln, database down: 500) / other (another API that answers every path with 404)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve


class Base(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


MODE = os.environ.get("RUNTIPI_MODE", "patched")


class Handler(Base):
    def reply(self, code, message):
        self.send(code, json.dumps({"statusCode": code, "message": message, "path": self.path}, separators=(",", ":")))

    def do_GET(self):
        if MODE == "other":
            self.send(404, '{"error":"not found"}')
        elif self.path == "/api/app-context":
            self.reply(401, "Unauthorized")
        elif self.path == "/api/auth/reset-password" and MODE in ("vuln", "dberror"):
            # CVE-2026-31881: public pending-reset status, removed in 4.8.0 (falls to the 404 below)
            self.send(200, '{"isRequestPending":false}')
        elif self.path.startswith("/api/user-config/"):
            if MODE == "vuln":
                self.reply(404, "APP_ERROR_APP_NOT_FOUND")
            elif MODE == "dberror":
                self.reply(500, "Internal server error")
            else:
                self.reply(401, "Unauthorized")
        else:
            self.reply(404, "Cannot GET " + self.path)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
