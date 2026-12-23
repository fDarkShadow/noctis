#!/usr/bin/env python3
"""Mock for CVE-2026-116861.
Modes (FC_MODE): vuln (1.1.0), patched (1.1.1), other (not WordPress), noconnect (vuln release, chat not connected), stale (fixed code, old readme), old (1.0.5, no key)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FC_MODE", "patched")
VERSIONS = {"vuln": "1.1.0", "noconnect": "1.1.0", "patched": "1.1.1", "stale": "1.1.0", "old": "1.0.5"}
TITLE = "Flexible Chat – AI chatbot plugin for WordPress and WooCommerce"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE in ("vuln", "patched", "stale") and self.path == "/":
            headers = '{"Authorization":"Bearer mock-key"}' if MODE == "vuln" else "[]"
            return self._send(200, '<script>var flexibleChat = {"config":{"webhookUrl":"x","webhookConfig":'
                              '{"method":"POST","headers":%s}}};</script>' % headers)
        if MODE in VERSIONS and self.path == "/wp-content/plugins/flexible-chat/readme.txt":
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSIONS[MODE]), "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
