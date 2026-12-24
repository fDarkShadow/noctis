#!/usr/bin/env python3
"""Easy Form mock for CVE-2025-66117 (ays_form_entry_report).
Modes (EASYFORM_REPORT_MODE): vuln, patched, noroute (vulnerable release, the route does not answer),
catchall (fixed readme, the vulnerable reply to every POST), other (not WordPress)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("EASYFORM_REPORT_MODE", "patched")
VERSION = "2.7.9" if MODE in ("patched", "catchall") else "2.7.8"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "other" and self.path == "/wp-content/plugins/easy-form/readme.txt":
            self._send(200, "=== Easy Form ===\nStable tag: %s\n" % VERSION, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("latin-1")).items()}
        ajax = self.path == "/wp-admin/admin-ajax.php" and form.get("action") == "ays_form_admin_ajax"
        report = ajax and form.get("function") == "ays_form_entry_report"
        if MODE == "catchall":
            self._send(200, '{"status":false}')
        elif report and MODE == "vuln":
            self._send(200, '{"status":false}')
        elif report and MODE == "patched":
            self._send(403, "-1")
        elif ajax and MODE in ("vuln", "patched"):
            self._send(200, "[]")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
