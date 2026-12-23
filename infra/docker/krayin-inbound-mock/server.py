#!/usr/bin/env python3
"""Krayin CRM inbound mail webhook mock (CVE-2026-90944).

KRAYIN_INBOUND_MODE: vuln, patched (token unset: 503), token (wrong token: 403),
broken (every POST fails with 500),
noroute (no inbound webhook, errors under /admin become 500), other (not Krayin, but the webhook path fails).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("KRAYIN_INBOUND_MODE", "patched")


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

    def _form(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
    def do_GET(self):
        if self.path != "/admin/login":
            self._send(404, "not found", "text/plain")
        elif MODE == "other":
            self._send(200, "<title>Sign In</title>", "text/html")
        else:
            self._send(200, '<title>Sign In</title><div>Powered by <a href="https://krayincrm.com/">Krayin</a></div>',
                       "text/html")

    def do_OPTIONS(self):
        allow = "GET,HEAD,DELETE" if MODE == "noroute" else "GET,HEAD,POST,DELETE"
        self.send_response(200)
        self.send_header("Allow", allow)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        self._form()
        if MODE == "broken":
            self._send(500, '{"message":"Server Error"}')
        elif not self.path.startswith("/admin/"):
            self._send(404, '{"message":"404 Page Not Found"}')
        elif self.path != "/admin/mail/inbound-parse":
            self._send(500, '{"message":"500 Internal Server Error"}')
        elif MODE == "patched":
            self._send(503, '{"message":"Inbound parsing is not configured."}')
        elif MODE == "token":
            self._send(403, '{"message":"Invalid inbound token."}')
        else:
            self._send(500, '{"message":"Server Error"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
