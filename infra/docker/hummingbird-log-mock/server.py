#!/usr/bin/env python3
"""Hummingbird Performance mock (CVE-2025-14437).

HB_MODE:
  vuln      / 3.18.0: the API log holds the Cloudflare key in clear
  vuln_token / 3.18.0: the API log holds a Cloudflare API token in clear
  version   / 3.18.0 readme, debug logging off (no log file)
  patched   / 3.18.1: the log masks the credential headers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("HB_MODE", "patched")
PLUGIN = "/wp-content/plugins/hummingbird-performance"
README = "=== Hummingbird Performance - Cache & Page Speed Optimization ===\nStable tag: %s\n"


def log():
    head = "[2026-01-01T00:00:00+00:00] WPHB API: Arguments:\n    [headers] => Array\n        (\n"
    if MODE == "vuln":
        lines = "            [X-Auth-Key] => 0123456789abcdef0123456789abcdef01234\n"
    elif MODE == "vuln_token":
        lines = "            [Authorization] => Bearer labTokenABCDEFGHIJKLMNOPQRSTUVWXYZ012345\n"
    else:
        lines = ("            [X-Auth-Key] => *** REDACTED PER SECURITY POLICY ***\n"
                 "            [Authorization] => *** REDACTED PER SECURITY POLICY ***\n")
    return head + lines + "        )\n"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == PLUGIN + "/readme.txt":
            self._send(200, README % ("3.18.1" if MODE == "patched" else "3.18.0"), "text/plain")
        elif path == "/wp-content/wphb-logs/api-debug.log" and MODE != "version":
            self._send(200, log(), "text/plain")
        else:
            self._send(404, "not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
