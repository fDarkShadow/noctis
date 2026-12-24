#!/usr/bin/env python3
"""Manager.io login page mock (CVE-2025-64180, CVE-2025-54122).
MANAGER_MODE=vuln (3085), patched (3086), vuln_2507 (2519), patched_2507 (2525) or other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MANAGER_MODE", "patched")
# CVE-2025-54122: builds of July 2025 print the version as a bare query string on their assets.
OLD = {"vuln_2507": "25.7.18.2519", "patched_2507": "25.7.21.2525"}
OLD_PAGE = (
    '<!DOCTYPE html><html lang="en"><head><title>Login</title>'
    '<link rel="shortcut icon" type="image/x-icon" href="favicon.ico" />'
    '<script src="resources/htmx/htmx.js?{v}"></script></head><body>'
    '<form method="POST"><label>Username</label><input type="text" name="Username" value="administrator" />'
    "<button>Next</button></form></body></html>"
)
VERSION = "25.11.1.3085" if MODE == "vuln" else "25.11.1.3086"

PAGE = (
    '<!DOCTYPE html><html lang="en"><head><title>Login</title>'
    '<link rel="shortcut icon" type="image/x-icon" href="favicon.ico?version={v}" />'
    '<script src="resources/htmx/htmx.js?version={v}"></script>'
    '<script src="resources/htmx-extensions/form.js?version={v}"></script></head><body>'
    '<form method="POST"><label>Username</label><input type="text" name="Username" value="administrator" />'
    "<button>Next</button></form><div>{v}</div></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "Kestrel"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            # Another application with a versioned favicon on its own login page.
            return self._send(200, '<title>Login</title><link href="favicon.ico?version=1.0.0.1">'
                                   '<input name="Username">')
        if self.path == "/login" and MODE in OLD:
            return self._send(200, OLD_PAGE.format(v=OLD[MODE]))
        if self.path == "/login":
            return self._send(200, PAGE.format(v=VERSION))
        self._send(302, "", [("Location", "/login")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
