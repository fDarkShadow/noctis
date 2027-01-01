#!/usr/bin/env python3
"""WordPress with the Drag and Drop Multiple File Upload for Contact Form 7 delete action (CVE-2025-14457).

DND_MODE     vuln (no ownership check when links are on) | patched
DND_LINKS    "yes" (default, "Send attachments as links" on) | "no"
DND_VERSION  version announced by readme.txt (default 1.3.9.2 / 1.3.9.3)
DND_PLAIN    "1": reply of releases <= 1.3.8.0 (plain text, no ownership check at all)
DND_PREFIX   directory WordPress lives under (default "")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("DND_MODE", "patched") == "vuln"
LINKS = os.environ.get("DND_LINKS", "yes") == "yes"
VERSION = os.environ.get("DND_VERSION", "1.3.9.2" if VULN else "1.3.9.3")
PLAIN = os.environ.get("DND_PLAIN", "") == "1"
PREFIX = os.environ.get("DND_PREFIX", "")
SLUG = "drag-and-drop-multiple-file-upload-contact-form-7"
NONCE = "0a1b2c3d4e"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == PREFIX + "/wp-content/plugins/%s/readme.txt" % SLUG:
            self._send(200, "=== Drag and Drop Multiple File Upload ===\nStable tag: %s\n" % VERSION, "text/plain")
        elif (parts.path == PREFIX + "/wp-admin/admin-ajax.php"
              and parse_qs(parts.query).get("action") == ["_wpcf7_check_nonce"]):
            self._send(200, '{"success":true,"data":"%s"}' % NONCE)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        form = parse_qs(raw.decode("utf-8", "replace"))
        if urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        if form.get("action") != ["dnd_codedropz_upload_delete"]:
            return self._send(400, "0", "text/plain")
        if form.get("security") != [NONCE]:
            return self._send(200, '{"success":false,"data":"The security nonce is invalid or expired."}')
        if "wpcf7_guest_user_id=" not in (self.headers.get("Cookie") or ""):
            return self._send(500, "critical error", "text/html")
        if PLAIN:
            return self._send(200, "It's not a valid upload directory", "text/html")
        if VULN and LINKS:
            return self._send(200, '{"success":false,"data":"It\'s not a valid upload directory"}')
        self._send(200, '{"success":false,"data":"Error: Unauthorized Request!"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
