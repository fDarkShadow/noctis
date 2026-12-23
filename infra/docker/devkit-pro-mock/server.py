#!/usr/bin/env python3
"""DevKit Pro mock (CVE-2026-14378).

DEVKIT_MODE: vuln (2.3.0: the revert_switch form is printed to anyone sending original_user_id)
| patched (3.0.0: never printed to an anonymous visitor).
DEVKIT_README: "none" hides readme.txt. DEVKIT_FORM: "none" omits the form. DEVKIT_DIR: WordPress folder ("" = web root).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

VULN = os.environ.get("DEVKIT_MODE", "patched") == "vuln"
DIR = os.environ.get("DEVKIT_DIR", "")


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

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
        if self.path == DIR + "/wp-content/plugins/devkit-pro/readme.txt":
            if os.environ.get("DEVKIT_README") == "none":
                return self._send(404, "Not found", "text/plain")
            version = "2.3.0" if VULN else "3.0.0"
            return self._send(200, "=== DevKit Pro ===\nStable tag: " + version + "\n", "text/plain")
        if self.path.split("?")[0] != DIR + "/":
            return self._send(404, "Not found", "text/plain")
        form = ""
        if VULN and os.environ.get("DEVKIT_FORM") != "none" and "original_user_id=" in self.headers.get("Cookie", ""):
            form = (
                '<div id="devkit-pro-switch-back"><form action="/wp-admin/admin-post.php" method="POST">'
                '<input type="hidden" name="action" value="revert_switch" />'
                '<input type="hidden" name="_wpnonce" value="0a1b2c3d4e" /></form></div>'
            )
        return self._send(200, "<html><body>Home" + form + "</body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
