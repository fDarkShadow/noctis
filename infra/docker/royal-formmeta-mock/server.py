#!/usr/bin/env python3
"""Royal Elementor Addons wpr_update_form_action_meta mock (CVE-2024-0516). Stores nothing.
ROYAL_META_MODE: vuln | patched (nonce required, admin-ajax prints 0) | subdir (vulnerable, WordPress under /wordpress) |
noajax (admin-ajax blocked, vulnerable readme) | noajax_fixed (admin-ajax blocked, fixed readme) |
stale (action answers 0, readme still announcing 1.3.87) | inactive (action not registered: 400 0, old readme) | catchall (same answer for every action)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("ROYAL_META_MODE", "patched")
PREFIX = "/wordpress" if MODE == "subdir" else ""
INVALID = '{"success":false,"data":"Invalid data provided"}'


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
        if self.path.split("?", 1)[0] == PREFIX + "/wp-content/plugins/royal-elementor-addons/readme.txt":
            version = "1.3.88" if MODE in ("patched", "noajax_fixed") else "1.3.87"
            return self._send(200, "=== Royal Elementor Addons and Templates ===\nStable tag: %s\n" % version, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        action = parse_qs(self.rfile.read(length).decode("latin-1")).get("action", [""])[0]
        if MODE == "catchall":
            return self._send(200, INVALID, "application/json")
        if MODE.startswith("noajax"):
            return self._send(403, "Forbidden")
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if action != "wpr_update_form_action_meta" or MODE == "inactive":
            return self._send(400, "0")
        if MODE in ("vuln", "subdir"):
            return self._send(200, INVALID, "application/json")
        self._send(200, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
