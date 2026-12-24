#!/usr/bin/env python3
"""JAY Login & Register mock for CVE-2025-14440.
Modes (JAY_MODE): vuln (2.4.01), patched (2.6.12, signed cookie), version (2.4.01, no user 1-5),
catchall (link printed with or without the cookie), id3 (only user 3 exists), noreadme (2.4.01, readme
blocked), other (not the plugin)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("JAY_MODE", "patched")
VERSIONS = {"vuln": "2.4.01", "version": "2.4.01", "catchall": "2.6.12", "id3": "2.4.01", "noreadme": "2.4.01", "patched": "2.6.12"}
LINK = ('<a href="http://site/wp-admin/index.php?action=jay_login_register_switch_back&#038;redirect_to=x'
        '&#038;_wpnonce=07bac55b51" id="jay-login-register-switch-back-footer">back to admin</a>')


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
        if MODE not in VERSIONS:
            return self._send(404, "Not found")
        if MODE != "noreadme" and self.path == "/wp-content/plugins/jay-login-register/readme.txt":
            return self._send(200, "=== JAY Login & Register ===\nStable tag: %s\n" % VERSIONS[MODE], "text/plain")
        if self.path != "/":
            return self._send(404, "Not found")
        cookie = re.search(r"jay_login_register_switched_from_user=(\d+)", self.headers.get("Cookie") or "")
        user = {"vuln": "1", "noreadme": "1", "id3": "3"}.get(MODE)
        link = MODE == "catchall" or (cookie is not None and cookie.group(1) == user)
        self._send(200, "<html><body>Home%s</body></html>" % (LINK if link else ""))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
