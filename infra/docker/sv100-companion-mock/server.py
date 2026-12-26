#!/usr/bin/env python3
"""WordPress with the SV100 Companion plugin: admin-post.php and the plugin readme."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("SV100_MODE", "patched")
PREFIX = "/wordpress" if MODE == "vuln_subdir" else ""
CORRUPT = '<div class="notice notice-error is-dismissible">Settings JSON corrupt</div>'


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
        readme = PREFIX + "/wp-content/plugins/sv100-companion/readme.txt"
        if self.path == readme and MODE not in ("other", "catchall"):
            version = "2.0.03" if MODE == "patched" else "2.0.02"
            self._send(200, f"=== SV100 Companion ===\nStable tag: {version}\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if MODE == "catchall":
            self._send(200, CORRUPT)
        elif self.path != PREFIX + "/wp-admin/admin-post.php" or MODE in ("other", "vuln_blocked"):
            self._send(404, "Not found")
        elif MODE.startswith("vuln") and "sv100_companion_sv_settings_all" in form:
            self._send(200, CORRUPT)
        else:
            self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
