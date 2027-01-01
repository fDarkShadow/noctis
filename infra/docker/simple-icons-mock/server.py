#!/usr/bin/env python3
"""WordPress with Simple Icons: the anonymous icon search action (CVE-2025-31786).

ICONS_MODE  vuln     the search answers without a session, as 2.8.4 does
            patched  the action is not registered for anonymous visitors (400 "0")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("ICONS_MODE", "patched")
FOUND = (r'{"icons":[{"slug":"github","svg":"<span class=\"simple-icon-github\" style=\"fill:#181717;\">'
         r'<svg role=\"img\"><\/svg><\/span>"}],"total_icons":"3","more_items":false}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "vuln" and form.get("action") == ["simpleicons_search_icons"]:
            return self._send(200, FOUND)
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
