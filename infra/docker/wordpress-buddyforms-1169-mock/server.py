#!/usr/bin/env python3
"""BuddyForms mock for CVE-2024-1169: vuln runs the upload handler for anyone, patched refuses with an empty body."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("BF_MODE", "patched")


README = ("=== Post Form - Registration Form - Profile Form for User Profiles ===\n"
          "Contributors: themekraft, buddyforms\nStable tag: %s\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def do_GET(self):
        if self.path == "/wp-content/plugins/buddyforms/readme.txt":
            return self._send(200, README % ("2.8.7" if MODE == "vuln" else "2.8.8"), "text/plain")
        if self.path == "/?bf_action=noctis":
            return self._send(200, '<script>var buddyformsGlobal = {"admin_url":"x","ajaxnonce":"0a1b2c3d4e"};</script>')
        return self._send(404, "Not found")

    def do_POST(self):
        f = self._form()
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if f.get("action") == "handle_dropped_media":
            if f.get("nonce") != "0a1b2c3d4e":
                return self._send(403, "-1")
            return self._send(200, "0" if MODE == "vuln" else "")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
