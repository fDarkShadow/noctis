#!/usr/bin/env python3
"""FotaWP theme mock (CVE-2024-43980).

FOTAWP_MODE: vuln | patched | hidden (vulnerable release, theme inactive) | catchall (answers every action)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("FOTAWP_MODE", "patched")
MISSING = '{"success":false,"data":"Error: Missing parameters."}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/wp-content/themes/fotawp/style.css" and MODE != "catchall":
            version = "1.4.2" if MODE == "patched" else "1.4.1"
            return self._send(200, f"/*\nTheme Name: FotaWP\nVersion: {version}\n*/\n", "text/css")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        action = parse_qs(body).get("action", [""])[0]
        if MODE == "catchall":
            return self._send(200, MISSING, "application/json")
        if action == "fotawp_rplugin_activation" and MODE == "vuln":
            return self._send(200, MISSING, "application/json")
        if action == "fotawp_rplugin_activation" and MODE == "patched":
            return self._send(403, "-1", "text/html")
        self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
