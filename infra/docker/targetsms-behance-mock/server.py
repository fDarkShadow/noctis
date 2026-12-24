#!/usr/bin/env python3
"""WordPress mock for the CVE-2025 lot 2131 plugin tests (TargetSMS, CTL Behance Importer Lite)."""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("LOT2131_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT2131_PRODUCT", "targetsms")
# "", "other" (not the plugin), "blocked" (AJAX filtered by a firewall), "inactive" (plugin files only),
# "catchall" (same page for every request)
VARIANT = os.environ.get("LOT2131_VARIANT", "")

READMES = {
    "targetsms": ("verification-sms-targetsms",
                  "=== Verification SMS with TargetSMS ===\nStable tag: 1.5\n"),
    "behance": ("ctl-behance-importer-lite",
                "=== CTL Behance Importer Lite ===\nStable tag: trunk\n\n== Changelog ==\n= 1.0 =\n"),
}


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
        slug, readme = READMES[PRODUCT]
        if VARIANT == "catchall":
            return self._send(200, "<h1>PHP Credits</h1> \"status\":false")
        if VARIANT != "other" and self.path == f"/wp-content/plugins/{slug}/readme.txt":
            # The fixed state of both plugins is removal: they were closed without a fix.
            if VULN or VARIANT in ("blocked", "inactive"):
                return self._send(200, readme, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if VARIANT == "catchall":
            return self.do_GET()
        if VARIANT == "blocked":
            return self._send(403, "Forbidden")
        if self.path != "/wp-admin/admin-ajax.php" or not VULN or VARIANT in ("other", "inactive"):
            return self._send(400, "0")
        if PRODUCT == "targetsms" and form.get("action") == "targetvrHHndler":
            if form.get("callback") == "phpcredits":
                return self._send(200, "<!DOCTYPE html><body><h1>PHP Credits</h1></body>")
            return self._send(200, '{"status":false}', "application/json")
        if PRODUCT == "behance" and form.get("action") == "ctl-behance-importer-lite":
            m = re.search(r"MD5\((\d+)\)", form.get("id_behance", ""))
            if form.get("execute") == "get-popup-work" and m and "UNION SELECT" in form["id_behance"]:
                title = hashlib.md5(m.group(1).encode()).hexdigest()
                return self._send(200, '{"title":"%s","views":null,"cover":false}' % title)
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
