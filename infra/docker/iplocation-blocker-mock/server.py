#!/usr/bin/env python3
"""IP2Location Country Blocker mock (CVE-2025-1361).

IPLCB_MODE:
  vuln      / 2.38.8: the settings backup is returned to anyone
  version   / 2.38.8 readme, but a firewall answers the backup request with 403
  patched   / 2.38.9: the backup needs an administrator
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IPLCB_MODE", "patched")
PLUGIN = "/wp-content/plugins/ip2location-country-blocker"
README = "=== IP2Location Country Blocker ===\nStable tag: %s\n"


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
        if self.path.split("?")[0] == PLUGIN + "/readme.txt":
            self._send(200, README % ("2.38.9" if MODE == "patched" else "2.38.8"), "text/plain")
        else:
            self._send(404, "not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != "/wp-admin/admin-post.php" or body != "action=download_backup":
            self._send(404, "not found")
        elif MODE == "vuln":
            self._send(200, '{"ip2location_country_blocker_frontend_enabled":"0","ip2location_country_blocker_token":""}',
                       "application/json")
        elif MODE == "version":
            self._send(403, "forbidden")
        else:
            self._send(200, "")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
