#!/usr/bin/env python3
"""ZIP Code Based Content Protection (CVE-2025-14353): plugin readme and public request form."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("ZIPCODE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("ZIPCODE_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _readme(self):
        version = "1.0.1" if VULN or VARIANT == "backport" else "1.0.3"
        name = "Another Plugin" if VARIANT == "other" else "ZIP Code Based Content Protection"
        return "=== %s ===\nContributors: PressTigers\nStable tag: %s\n" % (name, version)

    def do_GET(self):
        prefix = "/blog" if VARIANT == "subdir" else ""
        if VARIANT == "catchall":
            self._send(200, '{"status":false,"result":"welcome"}')
        elif self.path == prefix + "/wp-content/plugins/zip-code-based-content-protection/README.txt":
            self._send(200, self._readme(), "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        prefix = "/blog" if VARIANT == "subdir" else ""
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if VARIANT == "catchall":
            self._send(200, '{"status":false,"result":"welcome"}')
        elif self.path != prefix + "/wp-admin/admin-ajax.php" or "action=submit_email_against_zipcode" not in body:
            self._send(404, "Not found")
        elif VARIANT == "readme_only":
            self._send(400, "0")
        elif not VULN or VARIANT == "backport":
            self._send(200, '{"success":false,"data":"Invalid security token"}')
        elif "UNION%20SELECT%20987654" in body:
            self._send(200, '{"status":false,"result":"You have already requested this ZIP code."}')
        else:
            self._send(200, '{"status":true,"result":"Thank you."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
