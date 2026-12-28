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
        mode = MODE
        if mode == "vuln_hostcheck":
            # like 8.0.0 - 8.1.0 reached through a public DNS name: only "localhost" passes here
            if self.headers.get("Host", "").split(":")[0] != "localhost":
                return self._send(403, "Papercut doesn't answer to this host name.", "text/plain")
            mode = "vuln"
        if self.path == "/api/settings" and mode == "vuln":
            return self._send(200, '{"smtpIP":"Any","smtpPort":2525,"mcpEnabled":false,%s}' % ips, "application/json")
        if self.path == "/api/settings" and mode == "patched":
            return self._send(200, '{"smtpIP":"Any","smtpPort":2525,"mcpEnabled":false,"invokeProcessRuleEnabled":false,%s}' % ips, "application/json")
        if self.path == "/api/rules" and mode in ("vuln", "patched"):
            return self._send(200, '[{"type":"Relay","smtpPassword":"NOCTIS_SECRET"}]', "application/json")
        # 7.x and unrelated single-page apps answer every path with their index
        self._send(200, page)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
