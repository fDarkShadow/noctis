#!/usr/bin/env python3
"""PropertyHive mock for CVE-2025-66088 (applicant list export).
Modes (PROPERTYHIVE_EXPORT_MODE): vuln, patched, noroute (vulnerable release, the route does not answer),
catchall (fixed readme, the vulnerable reply to every POST), other (not WordPress)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("PROPERTYHIVE_EXPORT_MODE", "patched")
VERSION = "2.1.13" if MODE in ("patched", "catchall") else "2.1.12"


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
        if MODE != "other" and self.path == "/wp-content/plugins/propertyhive/README.txt":
            self._send(200, "=== Property Hive ===\nStable tag: %s\n" % VERSION, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("latin-1")).items()}
        export = (self.path == "/wp-admin/admin-post.php" and form.get("submitted_applicant_list") == "1"
                  and form.get("export_applicant_list_results") == "1")
        attach = [("Content-Disposition", "attachment;filename=applicant-list-20250101000000.csv")]
        if MODE == "catchall" or (export and MODE == "vuln"):
            self._send(200, 'Name,"Email Address"\n', "application/download", attach)
        elif export and MODE == "patched":
            self._send(403, '<div class="wp-die-message">Invalid request (nonce failure)</div>')
        else:
            self._send(200 if MODE != "other" else 404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
