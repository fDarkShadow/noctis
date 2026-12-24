#!/usr/bin/env python3
"""Mock of Drag and Drop Multiple File Upload for WooCommerce (CVE-2026-16054, CVE-2025-2941, CVE-2025-4403).

DND_MODE    "vuln" answers like 1.1.7, "patched" like 1.1.8
DND_DIR     directory WordPress lives under (default "")
DND_OTHER   "1": another plugin owns the nonce action and there is no plugin readme
DND_OLD     "1": a release without the nonce action (readme only, 1.0.5)
DND_VERSION version announced by the readme instead of the one implied above
DND_UPLOAD  "open": the upload action trusts the client's supported_type, like 1.1.6
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("DND_MODE", "patched") == "vuln"
DIR = os.environ.get("DND_DIR", "")
OTHER = os.environ.get("DND_OTHER") == "1"
OLD = os.environ.get("DND_OLD") == "1"
UPLOAD_OPEN = os.environ.get("DND_UPLOAD") == "open"
README = DIR + "/wp-content/plugins/drag-and-drop-multiple-file-upload-for-woocommerce/readme.txt"
NONCE = "c33adc0e30"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == README and not OTHER:
            version = os.environ.get("DND_VERSION") or ("1.0.5" if OLD else "1.1.7" if VULN else "1.1.8")
            self._send(200, "=== Drag and Drop Multiple File Upload for WooCommerce ===\nStable tag: %s\n" % version,
                       "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", "replace")
        if self.headers.get("Content-Type", "").startswith("multipart/"):
            self._upload(raw)
            return
        form = parse_qs(raw)
        action = form.get("action", [""])[0]
        if self.path != DIR + "/wp-admin/admin-ajax.php" or OLD:
            self._send(400, "0")
        elif action == "wc_upload_nonce":
            if VULN or OTHER:
                self._send(200, '{"success":true,"data":"%s"}' % NONCE, "application/json")
            else:
                self._send(200, '{"success":true,"data":{"nonce":"%s","token":"%s"}}' % (NONCE, "a" * 32),
                           "application/json")
        elif action == "dnd_codedropz_upload_delete_wc" and not OTHER:
            if form.get("security", [""])[0] != NONCE:
                self._send(200, '{"success":false,"data":"The security nonce is invalid or expired"}',
                           "application/json")
            elif VULN:
                self._send(200, "It's not a valid upload directory")
            else:
                self._send(403, '{"success":false,"data":"Missing upload session."}', "application/json")
        else:
            self._send(400, "0")

    def _upload(self, raw):
        """action=dnd_codedropz_upload_wc: nothing is written, only the answer is played."""
        fields = dict(re.findall(r'name="([^"]+)"\r\n\r\n([^\r]*)', raw))
        name = re.search(r'filename="([^"]+)"', raw)
        if (self.path != DIR + "/wp-admin/admin-ajax.php" or OLD or OTHER or not name
                or fields.get("action") != "dnd_codedropz_upload_wc"):
            self._send(400, "0")
        elif fields.get("security") != NONCE:
            self._send(200, '{"success":false,"data":"The security nonce is invalid or expired"}', "application/json")
        elif UPLOAD_OPEN and name.group(1).rsplit(".", 1)[-1] in fields.get("supported_type", "").split("|"):
            self._send(200, '{"success":true,"data":{"path":"\\/tmp_uploads\\/","file":"%s"}}' % name.group(1),
                       "application/json")
        else:
            self._send(200, '{"success":false,"data":"Uploaded file is not allowed for file type"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
