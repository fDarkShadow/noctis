#!/usr/bin/env python3
"""HeadlessX dashboard mock for the CVE-2026-154738 test.

LOT595_MODE=vuln proxies without a session (2.1.2), patched asks for one (2.2.0).
LOT595_VARIANT: "no_password" (2.2.0 with no dashboard password), "other" (another JSON API),
"old" (2.1.0: no operator list, only the dashboard counters).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("LOT595_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT595_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, payload):
        data = json.dumps(payload, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if VARIANT == "old" and self.path == "/api/dashboard/stats":
            return self._send(200, {"totalJobs": 0, "failedRate": "0.0%", "runningBrowsers": 0, "maxConcurrency": 5})
        if VARIANT == "other" and self.path == "/api/dashboard/stats":
            return self._send(200, {"totalJobs": 3})
        if VARIANT == "old" or self.path != "/api/operators/status":
            return self._send(404, {"success": False})
        if VARIANT == "other":
            return self._send(200, {"success": True, "data": {"operators": [{"id": 1}]}})
        if VARIANT == "no_password":
            return self._send(503, {"success": False, "error": {"code": "DASHBOARD_PASSWORD_NOT_CONFIGURED"}})
        if not VULN:
            return self._send(401, {"success": False, "error": {"code": "DASHBOARD_AUTH_REQUIRED"}})
        operator = {"id": "website", "name": "Website", "playgroundHref": "/playground/operators/website/scrape"}
        self._send(200, {"success": True, "data": {"operators": [operator]}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
