#!/usr/bin/env python3
"""WordPress with Gravity SMTP (CVE-2026-4020). Modes (GS_MODE): vuln, patched, other (unrelated catch-all)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = url.path if url.path != "/" else "/wp-json" + query.get("rest_route", [""])[0]
        if MODE == "other":
            self._send(200, '{"success":true,"data":{"feature_flags":{}}}', "application/json")
        elif route == "/wp-json/gravitysmtp/v1/tests/mock-data":
            if MODE == "vuln" and query.get("page") == ["gravitysmtp-settings"]:
                self._send(200, '{"gravitysmtp_admin_config":{"data":{"system_report_clipboard":"report"}},'
                                '"feature_flags":{}}', "application/json")
            else:
                self._send(401, '{"code":"rest_forbidden","data":{"status":401}}', "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
