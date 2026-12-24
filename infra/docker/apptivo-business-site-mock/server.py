#!/usr/bin/env python3
"""Apptivo Business Site mock (CVE-2025-31909).

APPTIVO_MODE: vuln (handler answers 500, readme 5.3), patched (nonce error, readme 5.4),
php5 (handler answers 200 empty, readme 5.3), catchall (every admin-ajax action answers 500).
APPTIVO_PREFIX: directory the site lives under.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("APPTIVO_MODE", "patched")
PREFIX = os.environ.get("APPTIVO_PREFIX", "")
FATAL = "<p>There has been a critical error on this website.</p>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == PREFIX + "/wp-content/plugins/apptivo-business-site/readme.txt":
            ver = "5.4" if MODE in ("patched", "catchall") else "5.3"
            self._send(200, "=== Apptivo Business Site CRM ===\nStable tag: %s\n" % ver, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        action = parse_qs(body).get("action", [""])[0]
        if MODE == "catchall":
            return self._send(500, FATAL)
        if action != "delete_ipbannedaccount":
            return self._send(400, "0")
        if MODE == "vuln":
            self._send(500, FATAL)
        elif MODE == "php5":
            self._send(200, "")
        else:
            self._send(200, '{"success":false,"data":"Invalid nonce"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
