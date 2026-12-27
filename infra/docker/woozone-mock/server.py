#!/usr/bin/env python3
"""WZone anonymous import action (CVE-2024-33544).

WOOZONE_MODE: vuln (action registered for visitors) or patched (not registered: WordPress answers 400 "0").
WOOZONE_README: version announced by the readme (not served when empty). WOOZONE_CATCHALL=1: every AJAX action
answers "Invalid action!" (a catch-all server that must not be reported).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WOOZONE_MODE", "patched")
README = os.environ.get("WOOZONE_README", "")
CATCHALL = os.environ.get("WOOZONE_CATCHALL") == "1"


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

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/woozone/readme.txt" and README:
            return self._send(200, f"=== WZone ===\nStable tag: {README}\n", "text/plain")
        if url.path == "/wp-admin/admin-ajax.php":
            action = parse_qs(url.query).get("action", [""])[0]
            if CATCHALL or (MODE == "vuln" and action == "WooZoneNoAWSImport"):
                return self._send(200, '{"status":"invalid","msg":"Invalid action!"}', "application/json")
            return self._send(400, "0")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
