#!/usr/bin/env python3
"""SiteVault Backup mock (CVE-2026-105071). SV_MODE: vuln (1.5.17, log served: nginx-like), apache (1.5.17, log
refused with 403), patched (1.5.18, dated log name does not exist), other (catch-all without the plugin)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SV_MODE", "patched")
README = "=== SiteVault - Backup, Restore, Migration & Cloning ===\nStable tag: %s\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>", "text/html")
        if self.path == "/wp-content/plugins/sitevault-backup-restore-migration/readme.txt":
            return self._send(200, README % ("1.5.18" if MODE == "patched" else "1.5.17"))
        m = re.match(r"/wp-content/sitevault-private/logs/sitevault-(\d{4}-\d\d-\d\d)\.log$", self.path)
        # The plugin last wrote its log three days ago.
        day = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 3 * 86400))
        if m and MODE == "apache":
            return self._send(403, "Forbidden")
        if m and MODE == "vuln" and m.group(1) == day:
            return self._send(200, "[%s 10:00:00] [INFO] Database backup created \n" % day)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
