#!/usr/bin/env python3
"""WordPress Mediavine Control Panel mock. MVCP_MODE: vuln | patched | catchall."""
import os
import json
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MVCP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, '{"success":true,"mcp_settings":[]}', "application/json")
        if url.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "vuln" and parse_qs(url.query).get("action") == ["mv_debug"]:
            report = {"name": "Mock", "version": "6.7", "php_version": "8.3", "mcp_settings": {"mcp_version": "2.10.6"},
                      "mcp_cron": {"mv_mcp_check_mode": False}, "debug": {"plugins": {"active": [], "inactive": []}}}
            return self._send(200, json.dumps(report), "application/json")
        self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
