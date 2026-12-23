#!/usr/bin/env python3
"""MindsDB status and web handler endpoints (CVE-2026-86173).

MINDSDB_MODE: vuln | patched (authentication on) | no_handler | newer | other
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MINDSDB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        auth = MODE == "patched"
        if self.path == "/api/status":
            if MODE == "other":
                return self._send(200, {"status": "ok", "version": "26.1.0", "auth": {"http_auth_enabled": False}})
            return self._send(200, {"mindsdb_version": "26.2.0" if MODE == "newer" else "26.1.0",
                                    "environment": "local",
                                    "auth": {"confirmed": not auth, "http_auth_enabled": auth,
                                             "provider": "local" if auth else "disabled"}})
        if self.path == "/api/handlers/web":
            if auth:
                return self._send(401, {"message": "Unauthorized"})
            ok = MODE != "no_handler"
            return self._send(200, {"name": "web", "import": {"success": ok,
                                    "error_message": None if ok else "No module named 'html2text'",
                                    "folder": "web_handler"}, "type": "data", "title": "web"})
        self._send(404, {"message": "Not Found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
