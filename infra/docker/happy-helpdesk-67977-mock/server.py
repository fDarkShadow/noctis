#!/usr/bin/env python3
"""HAPPY Helpdesk <= 1.0.8 missing authorization on role changes (CVE-2025-67977). MOCK_MODE=vuln|patched, MOCK_OTHER=1: another plugin's readme. MOCK_NO_POST=1: the action is filtered."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
OTHER = os.environ.get("MOCK_OTHER") == "1"
NO_POST = os.environ.get("MOCK_NO_POST") == "1"  # admin-post.php filtered: readme fallback


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/plain; charset=utf-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not OTHER and self.path == "/wp-content/plugins/happy-helpdesk-support-ticket-system/readme.txt":
            v = "1.0.8" if VULN else "1.0.9"
            return self._send(200, "=== HAPPY - Helpdesk Support Ticket System ===\nStable tag: trunk\n\n== Changelog ==\n/**%s - 2025.10.15**/\n- Fixed: security\n" % v)
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != "/wp-admin/admin-post.php":
            return self._send(404, "Not found")
        if VULN and not OTHER and not NO_POST and body == "happy_change_system_role_action=1&users%5B%5D=0":
            return self._send(302, headers=[("Location", "http://%s/wp-admin/users.php?happy_change_role_bulk_action_done=1" % self.headers.get("Host", "localhost"))])
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
