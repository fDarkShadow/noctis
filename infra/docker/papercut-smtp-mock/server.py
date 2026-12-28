#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PAPERCUT_SMTP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        page = "<!doctype html><title>Papercut SMTP</title><app-root></app-root>"
        ips = '"availableIPs":["Any","127.0.0.1"]'
        if self.path == "/api/settings" and MODE == "vuln":
            return self._send(200, '{"smtpIP":"Any","smtpPort":2525,"mcpEnabled":false,%s}' % ips, "application/json")
        if self.path == "/api/settings" and MODE == "patched":
            return self._send(200, '{"smtpIP":"Any","smtpPort":2525,"mcpEnabled":false,"invokeProcessRuleEnabled":false,%s}' % ips, "application/json")
        if self.path == "/api/rules" and MODE in ("vuln", "patched"):
            return self._send(200, '[{"type":"Relay","smtpPassword":"NOCTIS_SECRET"}]', "application/json")
        # 7.x and unrelated single-page apps answer every path with their index
        self._send(200, page)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
