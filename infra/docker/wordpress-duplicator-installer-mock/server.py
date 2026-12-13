#!/usr/bin/env python3
"""WordPress Duplicator leftover files mock. WD_MODE: vuln (/installer.php, /installer-backup.php and /database.sql
under /wordpress serve the Duplicator markers), patched (404), echo (every .php/.sql path serves the installer
and dump markers -> random-path control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WD_MODE", "patched")
INSTALLER = b"<html><head><title>Duplicator Pro - Installer</title></head><body>installer</body></html><!-- DUPLICATOR_PRO_INSTALLER_EOF -->"
DUMP = b"/* DUPLICATOR PRO MYSQL SCRIPT CREATED ON : 2021-01-01 */\nCREATE TABLE wp_users (id int);\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "echo":
            if p.endswith(".php"):
                return self._send(200, INSTALLER)
            if p.endswith(".sql"):
                return self._send(200, DUMP, "text/plain")
        if MODE == "vuln":
            if p in ("/wordpress/installer.php", "/wordpress/installer-backup.php"):
                return self._send(200, INSTALLER)
            if p == "/wordpress/database.sql":
                return self._send(200, DUMP, "text/plain")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
