#!/usr/bin/env python3
"""OpenObserve mock (CVE-2026-63645). OO_MODE: vuln (0.90.0), patched (0.90.3), other (200 to everything)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OO_MODE", "patched")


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
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>", "text/html")
        if self.path != "/config/runtime":
            return self._send(404, "{}")
        if MODE != "vuln":
            return self._send(401, '{"code":401,"message":"Unauthorized Access"}')
        config = {"_metadata": {"version": "v0.90.0"}, "auth": {"root_user_email": "root@example.com"},
                  "common": {"meta_postgres_dsn": "", "meta_ddl_dsn": ""}}
        return self._send(200, json.dumps(config, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
